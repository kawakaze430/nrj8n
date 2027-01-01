import { createCipheriv, createHmac, randomBytes } from 'node:crypto';
import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch12FeatureRepository } from '../db/batch12-postgres-repository';

export const DLP_REDACTION_EVENT_TYPE =
	'com.kestrel.r03.pii_secret_dlp_redaction_tokenization_pipe.v1';

export class DlpRedactionError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'DlpRedactionError';
	}
}

export const CreateDlpRedactionSchema = z.object({
	workflowId: z.string().min(3).max(128),
	destinationType: z.enum(['r38_llm', 'saas_webhook', 'r39_health', 'r20_fintech', 'r04_hr']),
	mode: z.enum(['redact', 'tokenize', 'block']).default('tokenize'),
	rawPayloadText: z.string().min(1).max(32768),
	complianceFramework: z.enum(['hipaa', 'gdpr', 'soc2', 'pci_dss']).default('hipaa'),
});

export const UpdateDlpRedactionSchema = z.object({
	version: z.number().int().min(1),
	mode: z.enum(['redact', 'tokenize', 'block']).optional(),
	auditStatus: z.enum(['logged', 'reviewed', 'archived']),
});

export type CreateDlpRedactionInput = z.infer<typeof CreateDlpRedactionSchema>;
export type UpdateDlpRedactionInput = z.infer<typeof UpdateDlpRedactionSchema>;

export interface EncryptedVaultTokenEntry {
	readonly tokenId: string;
	readonly entityType: 'ssn' | 'credit_card' | 'api_key' | 'email' | 'phi';
	readonly ivHex: string;
	readonly authTagHex: string;
	readonly ciphertextHex: string;
}

export interface DlpRedactionPayload {
	workflowId: string;
	destinationType: 'r38_llm' | 'saas_webhook' | 'r39_health' | 'r20_fintech' | 'r04_hr';
	mode: 'redact' | 'tokenize' | 'block';
	complianceFramework: 'hipaa' | 'gdpr' | 'soc2' | 'pci_dss';
	sanitizedPayloadText: string;
	redactedEntityCount: number;
	entityTypes: readonly string[];
	vaultTokens: readonly EncryptedVaultTokenEntry[];
	overheadMs: number;
	overheadSlaMet: boolean;
	auditStatus: 'logged' | 'reviewed' | 'archived';
	complianceDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

const PATTERNS: readonly {
	type: EncryptedVaultTokenEntry['entityType'];
	regex: RegExp;
	tag: string;
}[] = [
	{ type: 'ssn', regex: /\b\d{3}-\d{2}-\d{4}\b/g, tag: '[REDACTED_SSN]' },
	{ type: 'credit_card', regex: /\b(?:\d[ -]*?){13,16}\b/g, tag: '[REDACTED_CC]' },
	{
		type: 'api_key',
		regex: /\b(?:sk-[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._-]{12,})\b/g,
		tag: '[REDACTED_SECRET]',
	},
	{
		type: 'email',
		regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
		tag: '[REDACTED_EMAIL]',
	},
	{
		type: 'phi',
		regex: /\b(?:MRN-\d{5,10}|ICD10:[A-Z]\d{2}(?:\.\d{1,2})?)\b/g,
		tag: '[REDACTED_PHI]',
	},
];

function encryptVaultValue(
	value: string,
	entityType: EncryptedVaultTokenEntry['entityType'],
	signingSecret: string,
	encryptionKey: Buffer,
): EncryptedVaultTokenEntry {
	const iv = randomBytes(12);
	const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
	const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
	const authTag = cipher.getAuthTag();
	const tokenHash = createHmac('sha256', signingSecret)
		.update(`${entityType}:${value}`)
		.digest('hex')
		.slice(0, 16);
	return {
		tokenId: `vault:${entityType}:${tokenHash}`,
		entityType,
		ivHex: iv.toString('hex'),
		authTagHex: authTag.toString('hex'),
		ciphertextHex: encrypted.toString('hex'),
	};
}

export class DlpRedactionService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch12FeatureRepository<DlpRedactionPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly encryptionKey: Buffer,
	) {
		if (!signingSecret || signingSecret.length < 16) {
			throw new Error('DlpRedactionService requires a signingSecret of at least 16 characters');
		}
		if (encryptionKey.length !== 32) {
			throw new Error('DlpRedactionService requires a 32-byte AES-256-GCM encryptionKey');
		}
	}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateDlpRedactionInput,
	): Promise<{
		record: FeatureStateRow<DlpRedactionPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateDlpRedactionSchema.parse(rawInput);

		const runScrub = (): {
			sanitizedPayloadText: string;
			redactedEntityCount: number;
			entityTypes: string[];
			vaultTokens: EncryptedVaultTokenEntry[];
		} => {
			let text = input.rawPayloadText;
			let count = 0;
			const detectedTypes = new Set<string>();
			const vaultTokens: EncryptedVaultTokenEntry[] = [];

			for (const rule of PATTERNS) {
				text = text.replace(rule.regex, (matched) => {
					count += 1;
					detectedTypes.add(rule.type);
					if (input.mode === 'tokenize') {
						const entry = encryptVaultValue(
							matched,
							rule.type,
							this.signingSecret,
							this.encryptionKey,
						);
						vaultTokens.push(entry);
						return entry.tokenId;
					}
					return rule.tag;
				});
			}

			return {
				sanitizedPayloadText: text,
				redactedEntityCount: count,
				entityTypes: Array.from(detectedTypes).sort(),
				vaultTokens,
			};
		};

		const scrubStarted = Date.now();
		const { result: scrubbed, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => runScrub(),
			() => runScrub(),
		);
		const overheadMs = Math.max(1, Date.now() - scrubStarted);

		if (input.mode === 'block' && scrubbed.redactedEntityCount > 0) {
			throw new DlpRedactionError(
				403,
				'DLP_SENSITIVE_PAYLOAD_BLOCKED',
				`Blocked outbound payload containing ${scrubbed.redactedEntityCount} sensitive entities (${scrubbed.entityTypes.join(', ')}).`,
			);
		}

		const complianceDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			destinationType: input.destinationType,
			mode: input.mode,
			sanitizedPayloadText: scrubbed.sanitizedPayloadText,
			entityTypes: scrubbed.entityTypes,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: DLP_REDACTION_EVENT_TYPE,
			source: `/tenants/${principal.tenantId}/dlp-pipe/${input.workflowId}`,
			subject: input.destinationType,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				destinationType: input.destinationType,
				mode: input.mode,
				complianceFramework: input.complianceFramework,
				redactedEntityCount: scrubbed.redactedEntityCount,
				entityTypes: scrubbed.entityTypes,
				complianceDigestSha256,
			},
		});

		const payload: DlpRedactionPayload = {
			workflowId: input.workflowId,
			destinationType: input.destinationType,
			mode: input.mode,
			complianceFramework: input.complianceFramework,
			sanitizedPayloadText: scrubbed.sanitizedPayloadText,
			redactedEntityCount: scrubbed.redactedEntityCount,
			entityTypes: scrubbed.entityTypes,
			vaultTokens: scrubbed.vaultTokens,
			overheadMs,
			overheadSlaMet: overheadMs < 15,
			auditStatus: 'logged',
			complianceDigestSha256,
			degradedFallbackUsed,
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(1, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F56',
				entityId: row.id,
				action: 'create',
				latencyMs,
			});
		}

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<DlpRedactionPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<DlpRedactionPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateDlpRedactionInput,
	): Promise<{ record: FeatureStateRow<DlpRedactionPayload> | null; latencyMs: number }> {
		const startedAt = Date.now();
		const input = UpdateDlpRedactionSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(1, Date.now() - startedAt) };
		}

		const nextPayload: DlpRedactionPayload = {
			...existing.payload,
			mode: input.mode ?? existing.payload.mode,
			auditStatus: input.auditStatus,
			cloudEvent: buildCloudEventEnvelope({
				type: DLP_REDACTION_EVENT_TYPE,
				source: `/tenants/${principal.tenantId}/dlp-pipe/${existing.payload.workflowId}`,
				subject: existing.payload.destinationType,
				tenantId: principal.tenantId,
				data: {
					auditStatus: input.auditStatus,
					mode: input.mode ?? existing.payload.mode,
				},
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});

		const latencyMs = Math.max(1, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F56',
				entityId: id,
				action: 'update',
				latencyMs,
			});
		}
		return { record: updated, latencyMs };
	}

	async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(1, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F56',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
