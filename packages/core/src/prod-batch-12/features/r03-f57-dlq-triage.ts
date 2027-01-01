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

export const DLQ_TRIAGE_EVENT_TYPE =
	'com.kestrel.r03.real_time_dead_letter_queue_bulk_error_triage.v1';

export class DlqTriageError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'DlqTriageError';
	}
}

export const CreateDlqBucketSchema = z.object({
	workflowId: z.string().min(3).max(128),
	errorCode: z.string().min(2).max(64),
	rootCauseCategory: z.enum([
		'upstream_5xx',
		'auth_expired',
		'schema_mismatch',
		'timeout',
		'rate_limited',
	]),
	failedEventCount: z.number().int().min(1).max(10000),
	replayRps: z.number().int().min(1).max(1000).default(50),
	samplePayloadJson: z.string().min(2).max(16384).default('{}'),
});

export const UpdateDlqBucketSchema = z.object({
	version: z.number().int().min(1),
	action: z.enum(['patch_and_bulk_replay', 'quarantine', 'resolve']),
	patchedPayloadJson: z.string().min(2).max(16384).optional(),
	replayRps: z.number().int().min(1).max(1000).optional(),
});

export type CreateDlqBucketInput = z.infer<typeof CreateDlqBucketSchema>;
export type UpdateDlqBucketInput = z.infer<typeof UpdateDlqBucketSchema>;

export interface DlqTriagePayload {
	workflowId: string;
	errorCode: string;
	rootCauseCategory:
		| 'upstream_5xx'
		| 'auth_expired'
		| 'schema_mismatch'
		| 'timeout'
		| 'rate_limited';
	errorSignatureSha256: string;
	failedEventCount: number;
	replayedEventCount: number;
	droppedCount: 0;
	replayRps: number;
	estimatedReplaySeconds: number;
	samplePayloadJson: string;
	bucketStatus: 'open' | 'replayed' | 'quarantined' | 'resolved';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class DlqTriageService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch12FeatureRepository<DlqTriagePayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateDlqBucketInput,
	): Promise<{
		record: FeatureStateRow<DlqTriagePayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateDlqBucketSchema.parse(rawInput);

		try {
			JSON.parse(input.samplePayloadJson);
		} catch {
			throw new DlqTriageError(
				400,
				'DLQ_INVALID_PAYLOAD_JSON',
				'samplePayloadJson must be valid JSON.',
			);
		}

		const { result: errorSignatureSha256, degradedFallbackUsed } =
			await this.circuitBreaker.execute(
				async () =>
					sha256Canonical({
						workflowId: input.workflowId,
						errorCode: input.errorCode,
						rootCauseCategory: input.rootCauseCategory,
					}),
				() =>
					sha256Canonical({
						workflowId: input.workflowId,
						errorCode: input.errorCode,
						rootCauseCategory: input.rootCauseCategory,
					}),
			);

		const estimatedReplaySeconds = Math.ceil(input.failedEventCount / input.replayRps);

		const cloudEvent = buildCloudEventEnvelope({
			type: DLQ_TRIAGE_EVENT_TYPE,
			source: `/tenants/${principal.tenantId}/dlq/${input.workflowId}`,
			subject: errorSignatureSha256,
			data: {
				workflowId: input.workflowId,
				errorCode: input.errorCode,
				rootCauseCategory: input.rootCauseCategory,
				failedEventCount: input.failedEventCount,
				replayRps: input.replayRps,
				droppedCount: 0,
			},
		});

		const payload: DlqTriagePayload = {
			workflowId: input.workflowId,
			errorCode: input.errorCode,
			rootCauseCategory: input.rootCauseCategory,
			errorSignatureSha256,
			failedEventCount: input.failedEventCount,
			replayedEventCount: 0,
			droppedCount: 0,
			replayRps: input.replayRps,
			estimatedReplaySeconds,
			samplePayloadJson: input.samplePayloadJson,
			bucketStatus: 'open',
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
				featureId: 'R03-F57',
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
	): Promise<ReadonlyArray<FeatureStateRow<DlqTriagePayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<DlqTriagePayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateDlqBucketInput,
	): Promise<{ record: FeatureStateRow<DlqTriagePayload> | null; latencyMs: number }> {
		const startedAt = Date.now();
		const input = UpdateDlqBucketSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(1, Date.now() - startedAt) };
		}

		if (existing.payload.bucketStatus === 'resolved') {
			throw new DlqTriageError(
				409,
				'DLQ_BUCKET_ALREADY_RESOLVED',
				`DLQ bucket ${id} is already resolved and cannot be replayed.`,
			);
		}

		if (input.patchedPayloadJson !== undefined) {
			try {
				JSON.parse(input.patchedPayloadJson);
			} catch {
				throw new DlqTriageError(
					400,
					'DLQ_INVALID_PATCH_JSON',
					'patchedPayloadJson must be valid JSON.',
				);
			}
		}

		const nextRps = input.replayRps ?? existing.payload.replayRps;
		const nextStatus: DlqTriagePayload['bucketStatus'] =
			input.action === 'patch_and_bulk_replay'
				? 'replayed'
				: input.action === 'quarantine'
					? 'quarantined'
					: 'resolved';

		const replayedEventCount =
			input.action === 'patch_and_bulk_replay'
				? existing.payload.failedEventCount
				: existing.payload.replayedEventCount;

		const nextPayload: DlqTriagePayload = {
			...existing.payload,
			replayRps: nextRps,
			estimatedReplaySeconds: Math.ceil(existing.payload.failedEventCount / nextRps),
			samplePayloadJson: input.patchedPayloadJson ?? existing.payload.samplePayloadJson,
			replayedEventCount,
			droppedCount: 0,
			bucketStatus: nextStatus,
			cloudEvent: buildCloudEventEnvelope({
				type: DLQ_TRIAGE_EVENT_TYPE,
				source: `/tenants/${principal.tenantId}/dlq/${existing.payload.workflowId}`,
				subject: existing.payload.errorSignatureSha256,
				data: {
					action: input.action,
					bucketStatus: nextStatus,
					replayedEventCount,
					droppedCount: 0,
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
				featureId: 'R03-F57',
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
				featureId: 'R03-F57',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
