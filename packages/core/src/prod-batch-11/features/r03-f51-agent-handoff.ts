import { createCipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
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
import type { PostgresBatch11FeatureRepository } from '../db/batch11-postgres-repository';

export const AGENT_HANDOFF_EVENT_TYPE = 'com.kestrel.r03.long_running_agent_checkpoint_handoff.v1';

export class AgentHandoffError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AgentHandoffError';
	}
}

export const CreateAgentHandoffSchema = z.object({
	agentSessionId: z.string().min(3).max(128),
	microVmId: z.string().min(3).max(128),
	sourceSystem: z.enum(['r38_open_jarvis', 'r40_plane_agent']).default('r38_open_jarvis'),
	checkpointStateJson: z.string().min(2).max(32768),
	expectedWaitMinutes: z.number().int().min(1).max(10080).default(60),
	multiStageApproval: z.boolean().default(false),
	approvalChannel: z.enum(['web', 'slack', 'email']).default('slack'),
	callbackUrl: z.string().url().startsWith('https://'),
});

export const UpdateAgentHandoffSchema = z.object({
	version: z.number().int().min(1),
	resumeAction: z.enum(['approve_and_resume', 'cancel_checkpoint']),
	callbackTokenSignature: z.string().min(32).max(256),
	reviewerNote: z.string().max(500).optional(),
});

export type CreateAgentHandoffInput = z.infer<typeof CreateAgentHandoffSchema>;
export type UpdateAgentHandoffInput = z.infer<typeof UpdateAgentHandoffSchema>;

export interface EncryptedCheckpointBlob {
	ivHex: string;
	authTagHex: string;
	ciphertextHex: string;
}

export interface AgentHandoffPayload {
	agentSessionId: string;
	microVmId: string;
	sourceSystem: 'r38_open_jarvis' | 'r40_plane_agent';
	expectedWaitMinutes: number;
	multiStageApproval: boolean;
	approvalChannel: 'web' | 'slack' | 'email';
	callbackUrl: string;
	idleVmMinutesBurned: 0;
	status: 'suspended' | 'resumed' | 'cancelled';
	checkpointDigestSha256: string;
	encryptedCheckpoint: EncryptedCheckpointBlob;
	callbackTokenSignature: string;
	reviewerNote: string | null;
	resumedAt: string | null;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function encryptCheckpointAes256Gcm(
	plaintext: string,
	encryptionKey: Buffer,
): EncryptedCheckpointBlob {
	const iv = randomBytes(12);
	const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
	const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
	const authTag = cipher.getAuthTag();
	return {
		ivHex: iv.toString('hex'),
		authTagHex: authTag.toString('hex'),
		ciphertextHex: encrypted.toString('hex'),
	};
}

function signCallbackToken(
	signingSecret: string,
	params: {
		tenantId: string;
		agentSessionId: string;
		microVmId: string;
		checkpointDigestSha256: string;
	},
): string {
	return createHmac('sha256', signingSecret)
		.update(
			`${params.tenantId}:${params.agentSessionId}:${params.microVmId}:${params.checkpointDigestSha256}`,
		)
		.digest('hex');
}

function verifyHexSignature(expectedHex: string, providedHex: string): boolean {
	if (expectedHex.length !== providedHex.length) {
		return false;
	}
	const a = Buffer.from(expectedHex, 'utf8');
	const b = Buffer.from(providedHex, 'utf8');
	return a.length === b.length && timingSafeEqual(a, b);
}

export class AgentHandoffService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch11FeatureRepository<AgentHandoffPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly encryptionKey: Buffer,
	) {
		if (!signingSecret || signingSecret.length < 16) {
			throw new Error('AgentHandoffService requires a signingSecret of at least 16 characters');
		}
		if (encryptionKey.length !== 32) {
			throw new Error('AgentHandoffService requires a 32-byte AES-256-GCM encryptionKey');
		}
	}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateAgentHandoffInput,
	): Promise<{
		record: FeatureStateRow<AgentHandoffPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateAgentHandoffSchema.parse(rawInput);

		if (input.expectedWaitMinutes < 15 && !input.multiStageApproval) {
			throw new AgentHandoffError(
				400,
				'HANDOFF_WAIT_THRESHOLD_NOT_MET',
				'Firecracker checkpoint handoff requires expectedWaitMinutes >= 15 or multiStageApproval=true.',
			);
		}

		const { result: checkpointArtifacts, degradedFallbackUsed } =
			await this.circuitBreaker.execute<{
				checkpointDigestSha256: string;
				encryptedCheckpoint: EncryptedCheckpointBlob;
				callbackTokenSignature: string;
			}>(
				async () => {
					const checkpointDigestSha256 = sha256Canonical({
						tenantId: principal.tenantId,
						agentSessionId: input.agentSessionId,
						microVmId: input.microVmId,
						checkpointStateJson: input.checkpointStateJson,
					});
					const encryptedCheckpoint = encryptCheckpointAes256Gcm(
						input.checkpointStateJson,
						this.encryptionKey,
					);
					const callbackTokenSignature = signCallbackToken(this.signingSecret, {
						tenantId: principal.tenantId,
						agentSessionId: input.agentSessionId,
						microVmId: input.microVmId,
						checkpointDigestSha256,
					});
					return {
						checkpointDigestSha256,
						encryptedCheckpoint,
						callbackTokenSignature,
					};
				},
				() => {
					const checkpointDigestSha256 = sha256Canonical({
						tenantId: principal.tenantId,
						agentSessionId: input.agentSessionId,
						microVmId: input.microVmId,
						fallback: true,
					});
					const encryptedCheckpoint = encryptCheckpointAes256Gcm(
						input.checkpointStateJson,
						this.encryptionKey,
					);
					const callbackTokenSignature = signCallbackToken(this.signingSecret, {
						tenantId: principal.tenantId,
						agentSessionId: input.agentSessionId,
						microVmId: input.microVmId,
						checkpointDigestSha256,
					});
					return {
						checkpointDigestSha256,
						encryptedCheckpoint,
						callbackTokenSignature,
					};
				},
			);

		const cloudEvent = buildCloudEventEnvelope({
			type: AGENT_HANDOFF_EVENT_TYPE,
			source: `/tenants/${principal.tenantId}/agent-handoff/${input.agentSessionId}`,
			subject: input.microVmId,
			data: {
				agentSessionId: input.agentSessionId,
				microVmId: input.microVmId,
				sourceSystem: input.sourceSystem,
				expectedWaitMinutes: input.expectedWaitMinutes,
				idleVmMinutesBurned: 0,
				status: 'suspended',
				checkpointDigestSha256: checkpointArtifacts.checkpointDigestSha256,
			},
		});

		const payload: AgentHandoffPayload = {
			agentSessionId: input.agentSessionId,
			microVmId: input.microVmId,
			sourceSystem: input.sourceSystem,
			expectedWaitMinutes: input.expectedWaitMinutes,
			multiStageApproval: input.multiStageApproval,
			approvalChannel: input.approvalChannel,
			callbackUrl: input.callbackUrl,
			idleVmMinutesBurned: 0,
			status: 'suspended',
			checkpointDigestSha256: checkpointArtifacts.checkpointDigestSha256,
			encryptedCheckpoint: checkpointArtifacts.encryptedCheckpoint,
			callbackTokenSignature: checkpointArtifacts.callbackTokenSignature,
			reviewerNote: null,
			resumedAt: null,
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
				featureId: 'R03-F51',
				entityId: row.id,
				action: 'create',
				latencyMs,
			});
		}

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		principal: { tenantId: string },
		limit = 50,
		offset = 0,
	): Promise<{ items: readonly FeatureStateRow<AgentHandoffPayload>[]; latencyMs: number }> {
		const startedAt = Date.now();
		const items = await this.repo.listByTenant(principal.tenantId, limit, offset);
		return { items, latencyMs: Math.max(1, Date.now() - startedAt) };
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<{ record: FeatureStateRow<AgentHandoffPayload> | null; latencyMs: number }> {
		const startedAt = Date.now();
		const record = await this.repo.findById(principal.tenantId, id);
		return { record, latencyMs: Math.max(1, Date.now() - startedAt) };
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateAgentHandoffInput,
	): Promise<{ record: FeatureStateRow<AgentHandoffPayload> | null; latencyMs: number }> {
		const startedAt = Date.now();
		const input = UpdateAgentHandoffSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(1, Date.now() - startedAt) };
		}

		if (existing.payload.status !== 'suspended') {
			throw new AgentHandoffError(
				409,
				'HANDOFF_ALREADY_FINALIZED',
				`Checkpoint handoff ${id} is already in terminal status '${existing.payload.status}'.`,
			);
		}

		const expectedSig = signCallbackToken(this.signingSecret, {
			tenantId: principal.tenantId,
			agentSessionId: existing.payload.agentSessionId,
			microVmId: existing.payload.microVmId,
			checkpointDigestSha256: existing.payload.checkpointDigestSha256,
		});
		if (!verifyHexSignature(expectedSig, input.callbackTokenSignature)) {
			throw new AgentHandoffError(
				403,
				'HANDOFF_CALLBACK_TOKEN_INVALID',
				'Signed callback token verification failed (HMAC-SHA256 mismatch).',
			);
		}

		const nextStatus: 'resumed' | 'cancelled' =
			input.resumeAction === 'approve_and_resume' ? 'resumed' : 'cancelled';
		const resumedAt = new Date().toISOString();

		const nextPayload: AgentHandoffPayload = {
			...existing.payload,
			status: nextStatus,
			reviewerNote: input.reviewerNote ?? null,
			resumedAt,
			cloudEvent: buildCloudEventEnvelope({
				type: AGENT_HANDOFF_EVENT_TYPE,
				source: `/tenants/${principal.tenantId}/agent-handoff/${existing.payload.agentSessionId}`,
				subject: existing.payload.microVmId,
				data: {
					agentSessionId: existing.payload.agentSessionId,
					microVmId: existing.payload.microVmId,
					status: nextStatus,
					resumedAt,
					idleVmMinutesBurned: 0,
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
				featureId: 'R03-F51',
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
				featureId: 'R03-F51',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
