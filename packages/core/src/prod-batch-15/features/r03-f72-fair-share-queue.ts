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
import type { PostgresBatch15FeatureRepository } from '../db/batch15-postgres-repository';

export const FAIR_SHARE_QUEUE_EVENT_TYPE =
	'com.kestrel.r03.real_time_backpressure_tenant_fair_share_queueing.v1';

export class FairShareQueueError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'FairShareQueueError';
	}
}

export const CreateFairShareQueueSchema = z.object({
	poolName: z.string().min(3).max(128),
	slaTier: z
		.enum(['shared_standard', 'pro_priority', 'enterprise_dedicated'])
		.default('shared_standard'),
	tenantWeight: z.number().int().min(1).max(100).default(10),
	quantumJobs: z.number().int().min(1).max(1000).default(25),
	interactiveP99TargetMs: z.number().int().min(10).max(250).default(200),
	noisyNeighborJobsQueued: z.number().int().min(0).max(1_000_000).default(0),
});

export const UpdateFairShareQueueSchema = z.object({
	version: z.number().int().min(1),
	tenantWeight: z.number().int().min(1).max(100).optional(),
	backpressureState: z.enum(['nominal', 'throttled', 'draining', 'archived']),
});

export type CreateFairShareQueueInput = z.infer<typeof CreateFairShareQueueSchema>;
export type UpdateFairShareQueueInput = z.infer<typeof UpdateFairShareQueueSchema>;

export interface FairShareQueuePayload {
	poolName: string;
	slaTier: 'shared_standard' | 'pro_priority' | 'enterprise_dedicated';
	algorithm: 'deficit_round_robin';
	dedicatedPoolIsolated: boolean;
	tenantWeight: number;
	quantumJobs: number;
	interactiveP99TargetMs: number;
	noisyNeighborJobsQueued: number;
	backpressureState: 'nominal' | 'throttled' | 'draining' | 'archived';
	schedulerPolicyDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class FairShareQueueService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch15FeatureRepository<FairShareQueuePayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateFairShareQueueInput,
	): Promise<{
		record: FeatureStateRow<FairShareQueuePayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateFairShareQueueSchema.parse(rawInput);

		if (input.interactiveP99TargetMs > 250) {
			throw new FairShareQueueError(
				400,
				'QUEUE_SLA_TARGET_EXCEEDED',
				'interactiveP99TargetMs must stay <= 250ms.',
			);
		}

		const backpressureState: FairShareQueuePayload['backpressureState'] =
			input.noisyNeighborJobsQueued >= 50_000 ? 'throttled' : 'nominal';

		const schedulerPolicyDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			poolName: input.poolName,
			slaTier: input.slaTier,
			tenantWeight: input.tenantWeight,
			quantumJobs: input.quantumJobs,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: FAIR_SHARE_QUEUE_EVENT_TYPE,
			source: 'urn:nrj8n:batch15:r03-f72',
			subject: input.poolName,
			tenantId: principal.tenantId,
			data: {
				poolName: input.poolName,
				slaTier: input.slaTier,
				backpressureState,
				interactiveP99TargetMs: input.interactiveP99TargetMs,
			},
		});

		const payload: FairShareQueuePayload = {
			poolName: input.poolName,
			slaTier: input.slaTier,
			algorithm: 'deficit_round_robin',
			dedicatedPoolIsolated: input.slaTier === 'enterprise_dedicated',
			tenantWeight: input.tenantWeight,
			quantumJobs: input.quantumJobs,
			interactiveP99TargetMs: input.interactiveP99TargetMs,
			noisyNeighborJobsQueued: input.noisyNeighborJobsQueued,
			backpressureState,
			schedulerPolicyDigestSha256,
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
			featureId: 'R03-F72',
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
	): Promise<readonly FeatureStateRow<FairShareQueuePayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<FairShareQueuePayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateFairShareQueueInput,
	): Promise<{
		record: FeatureStateRow<FairShareQueuePayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateFairShareQueueSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		const cloudEvent = buildCloudEventEnvelope({
			type: FAIR_SHARE_QUEUE_EVENT_TYPE,
			source: 'urn:nrj8n:batch15:r03-f72',
			subject: current.poolName,
			tenantId: principal.tenantId,
			data: {
				poolName: current.poolName,
				backpressureState: input.backpressureState,
				tenantWeight: input.tenantWeight ?? current.tenantWeight,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				tenantWeight: input.tenantWeight ?? current.tenantWeight,
				backpressureState: input.backpressureState,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F72',
				entityId: id,
				action: 'update',
				latencyMs,
			});
		}

		return { record: updated, latencyMs };
	}

	async delete(principal: { tenantId: string; actorId: string }, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F72',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
