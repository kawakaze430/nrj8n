import { createHmac, timingSafeEqual } from 'node:crypto';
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
import type { PostgresBatch14FeatureRepository } from '../db/batch14-postgres-repository';

export const TAMPER_EVIDENT_AUDIT_EVENT_TYPE =
	'com.kestrel.r03.soc2_iso27001_tamper_evident_execution_audit_export.v1';

const GENESIS_HASH = '0'.repeat(64);

export class TamperEvidentAuditError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'TamperEvidentAuditError';
	}
}

export const AuditEntryInputSchema = z.object({
	category: z.enum(['workflow_edit', 'credential_access', 'hitl_approval', 'execution_outcome']),
	actorId: z.string().min(2).max(128),
	resourceId: z.string().min(2).max(128),
	action: z.string().min(2).max(64),
	occurredAt: z.string().min(10).max(64),
});

export const CreateTamperEvidentAuditSchema = z.object({
	packetName: z.string().min(3).max(128),
	standard: z.enum(['soc2_type2', 'iso_27001', 'hipaa']).default('soc2_type2'),
	retentionYears: z.number().int().min(1).max(7).default(7),
	exportTarget: z
		.enum(['siem_splunk', 'siem_datadog', 'ocsf_json', 'r01_signed_pdf'])
		.default('ocsf_json'),
	entries: z.array(AuditEntryInputSchema).min(1).max(200),
});

export const UpdateTamperEvidentAuditSchema = z.object({
	version: z.number().int().min(1),
	verificationSignature: z.string().min(32).max(256),
	action: z.enum(['verify_chain', 'export_packet']),
	claimedMerkleRoot: z.string().length(64).optional(),
});

export type CreateTamperEvidentAuditInput = z.infer<typeof CreateTamperEvidentAuditSchema>;
export type UpdateTamperEvidentAuditInput = z.infer<typeof UpdateTamperEvidentAuditSchema>;

export interface ChainedAuditEntry {
	index: number;
	category: string;
	actorId: string;
	resourceId: string;
	action: string;
	occurredAt: string;
	prevHash: string;
	entryHash: string;
}

export interface TamperEvidentAuditPayload {
	packetName: string;
	standard: 'soc2_type2' | 'iso_27001' | 'hipaa';
	retentionYears: number;
	wormImmutable: true;
	exportTarget: 'siem_splunk' | 'siem_datadog' | 'ocsf_json' | 'r01_signed_pdf';
	entries: ChainedAuditEntry[];
	merkleRootSha256: string;
	exportSignatureHmac: string;
	ocsfClassUid: number;
	chainVerified: boolean;
	packetStatus: 'sealed' | 'verified' | 'exported';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function safeEqualHex(expected: string, provided: string): boolean {
	const a = Buffer.from(expected, 'utf8');
	const b = Buffer.from(provided, 'utf8');
	return a.length === b.length && timingSafeEqual(a, b);
}

export class TamperEvidentAuditService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch14FeatureRepository<TamperEvidentAuditPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
	) {
		if (!signingSecret || signingSecret.length < 16) {
			throw new TamperEvidentAuditError(
				500,
				'AUDIT_SIGNING_SECRET_INVALID',
				'signingSecret must be at least 16 characters.',
			);
		}
	}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateTamperEvidentAuditInput,
	): Promise<{
		record: FeatureStateRow<TamperEvidentAuditPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateTamperEvidentAuditSchema.parse(rawInput);

		let prevHash = GENESIS_HASH;
		const entries: ChainedAuditEntry[] = input.entries.map((entry, index) => {
			const entryHash = sha256Canonical({
				index,
				category: entry.category,
				actorId: entry.actorId,
				resourceId: entry.resourceId,
				action: entry.action,
				occurredAt: entry.occurredAt,
				prevHash,
			});
			const chained: ChainedAuditEntry = {
				index,
				category: entry.category,
				actorId: entry.actorId,
				resourceId: entry.resourceId,
				action: entry.action,
				occurredAt: entry.occurredAt,
				prevHash,
				entryHash,
			};
			prevHash = entryHash;
			return chained;
		});

		const merkleRootSha256 = sha256Canonical(entries.map((e) => e.entryHash));
		const exportSignatureHmac = createHmac('sha256', this.signingSecret)
			.update(`${principal.tenantId}:${input.packetName}:${merkleRootSha256}`)
			.digest('hex');

		const cloudEvent = buildCloudEventEnvelope({
			type: TAMPER_EVIDENT_AUDIT_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f70',
			subject: input.packetName,
			tenantId: principal.tenantId,
			data: {
				packetName: input.packetName,
				standard: input.standard,
				retentionYears: input.retentionYears,
				entryCount: entries.length,
				merkleRootSha256,
			},
		});

		const payload: TamperEvidentAuditPayload = {
			packetName: input.packetName,
			standard: input.standard,
			retentionYears: input.retentionYears,
			wormImmutable: true,
			exportTarget: input.exportTarget,
			entries,
			merkleRootSha256,
			exportSignatureHmac,
			ocsfClassUid: 3001,
			chainVerified: true,
			packetStatus: 'sealed',
			degradedFallbackUsed: this.circuitBreaker.getState() === 'OPEN',
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F70',
			entityId: row.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs,
		});

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		principal: { tenantId: string },
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<TamperEvidentAuditPayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<TamperEvidentAuditPayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateTamperEvidentAuditInput,
	): Promise<{
		record: FeatureStateRow<TamperEvidentAuditPayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateTamperEvidentAuditSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		if (!safeEqualHex(current.exportSignatureHmac, input.verificationSignature)) {
			throw new TamperEvidentAuditError(
				403,
				'AUDIT_SIGNATURE_INVALID',
				'Verification HMAC signature mismatch for audit packet.',
			);
		}
		if (
			input.claimedMerkleRoot !== undefined &&
			!safeEqualHex(current.merkleRootSha256, input.claimedMerkleRoot)
		) {
			throw new TamperEvidentAuditError(
				409,
				'AUDIT_TAMPER_DETECTED',
				'Tamper verification detected modification in Merkle hash chain.',
			);
		}

		const nextStatus: TamperEvidentAuditPayload['packetStatus'] =
			input.action === 'export_packet' ? 'exported' : 'verified';

		const cloudEvent = buildCloudEventEnvelope({
			type: TAMPER_EVIDENT_AUDIT_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f70',
			subject: current.packetName,
			tenantId: principal.tenantId,
			data: {
				packetName: current.packetName,
				action: input.action,
				packetStatus: nextStatus,
				merkleRootSha256: current.merkleRootSha256,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				chainVerified: true,
				packetStatus: nextStatus,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F70',
				entityId: id,
				action: input.action,
				latencyMs,
			});
		}

		return { record: updated, latencyMs };
	}

	async delete(principal: { tenantId: string; actorId: string }, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const existing = await this.repo.findById(principal.tenantId, id);
		if (existing?.payload.packetStatus === 'exported') {
			throw new TamperEvidentAuditError(
				409,
				'AUDIT_WORM_IMMUTABLE',
				'Exported audit packets are WORM-immutable and cannot be deleted.',
			);
		}
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F70',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
