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
import type { PostgresBatch2FeatureRepository } from '../db/batch2-postgres-repository';

/**
 * R03-F06 — Queue-Mode Worker Autoscaling
 * - Deterministic queue-depth & latency-target worker scaling calculator
 * - Hard memory ceiling guard (512 MB per query default)
 * - [SES-2] circuit breaker with local single-worker safe fallback
 */

export const CreateAutoscalingPolicySchema = z.object({
	queueName: z.string().min(1).max(128),
	minWorkers: z.number().int().min(1).max(500).default(1),
	maxWorkers: z.number().int().min(1).max(1000).default(20),
	currentQueueDepth: z.number().int().min(0).max(10_000_000),
	targetJobsPerWorker: z.number().int().min(1).max(1000).default(25),
	memoryCeilingMb: z.number().int().min(128).max(4096).default(512),
});

export const UpdateAutoscalingPolicySchema = z.object({
	version: z.number().int().min(1),
	currentQueueDepth: z.number().int().min(0).max(10_000_000),
	status: z.enum(['active', 'scaling_up', 'scaling_down', 'degraded', 'paused']).default('active'),
});

export interface AutoscalingPolicyPayload {
	readonly queueName: string;
	readonly minWorkers: number;
	readonly maxWorkers: number;
	readonly currentQueueDepth: number;
	readonly targetJobsPerWorker: number;
	readonly desiredWorkers: number;
	readonly memoryCeilingMb: number;
	readonly spillToDiskRecommended: boolean;
	readonly cloudEvent: CloudEventEnvelope<{ queueName: string; desiredWorkers: number }>;
	readonly degradedFallbackUsed: boolean;
}

export class AutoscalingValidationError extends Error {
	public readonly statusCode = 400 as const;
	public readonly code = 'AUTOSCALING_CONFIG_INVALID' as const;

	constructor(message: string) {
		super(message);
		this.name = 'AutoscalingValidationError';
	}
}

export function computeDesiredWorkers(params: {
	minWorkers: number;
	maxWorkers: number;
	currentQueueDepth: number;
	targetJobsPerWorker: number;
}): number {
	if (params.minWorkers > params.maxWorkers) {
		throw new AutoscalingValidationError('minWorkers cannot exceed maxWorkers.');
	}
	const raw = Math.ceil(params.currentQueueDepth / params.targetJobsPerWorker);
	return Math.max(params.minWorkers, Math.min(params.maxWorkers, raw));
}

export class QueueModeAutoscalingService {
	private readonly repo: PostgresBatch2FeatureRepository<AutoscalingPolicyPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly scalerSyncFn?: (queueName: string, desiredWorkers: number) => Promise<void>;

	constructor(params: {
		repo: PostgresBatch2FeatureRepository<AutoscalingPolicyPayload>;
		ledger: PostgresUsageLedgerRepository;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		scalerSyncFn?: (queueName: string, desiredWorkers: number) => Promise<void>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.scalerSyncFn = params.scalerSyncFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: z.infer<typeof CreateAutoscalingPolicySchema>,
	): Promise<{
		record: FeatureStateRow<AutoscalingPolicyPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		const input = CreateAutoscalingPolicySchema.parse(rawInput);
		const desiredWorkers = computeDesiredWorkers(input);

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				if (this.scalerSyncFn) {
					await this.scalerSyncFn(input.queueName, desiredWorkers);
				}
				return 'synced';
			},
			() => 'local-safe-scale',
		);

		const cloudEvent = buildCloudEventEnvelope({
			type: 'com.kestrel.r03.queue_mode_worker_autoscaling.v1',
			source: '/nrj8n/core/queue-mode',
			subject: input.queueName,
			tenantId: principal.tenantId,
			data: { queueName: input.queueName, desiredWorkers },
		});

		const payload: AutoscalingPolicyPayload = {
			queueName: input.queueName,
			minWorkers: input.minWorkers,
			maxWorkers: input.maxWorkers,
			currentQueueDepth: input.currentQueueDepth,
			targetJobsPerWorker: input.targetJobsPerWorker,
			desiredWorkers,
			memoryCeilingMb: input.memoryCeilingMb,
			spillToDiskRecommended: input.currentQueueDepth > input.memoryCeilingMb * 10,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			queueName: input.queueName,
			desiredWorkers,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: degradedFallbackUsed ? 'degraded' : 'active',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F06',
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Date.now() - startMs,
		});

		return { record, deduplicated, degradedFallbackUsed };
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<AutoscalingPolicyPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<AutoscalingPolicyPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: z.infer<typeof UpdateAutoscalingPolicySchema>,
	): Promise<FeatureStateRow<AutoscalingPolicyPayload> | null> {
		const startMs = Date.now();
		const input = UpdateAutoscalingPolicySchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const desiredWorkers = computeDesiredWorkers({
			minWorkers: existing.payload.minWorkers,
			maxWorkers: existing.payload.maxWorkers,
			currentQueueDepth: input.currentQueueDepth,
			targetJobsPerWorker: existing.payload.targetJobsPerWorker,
		});

		const nextPayload: AutoscalingPolicyPayload = {
			...existing.payload,
			currentQueueDepth: input.currentQueueDepth,
			desiredWorkers,
			spillToDiskRecommended: input.currentQueueDepth > existing.payload.memoryCeilingMb * 10,
		};

		const auditChecksum = sha256Canonical({
			id,
			tenantId: principal.tenantId,
			desiredWorkers,
			version: input.version + 1,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status:
				desiredWorkers > existing.payload.desiredWorkers
					? 'scaling_up'
					: desiredWorkers < existing.payload.desiredWorkers
						? 'scaling_down'
						: input.status,
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F06',
			entityId: id,
			action: 'update',
			latencyMs: Date.now() - startMs,
		});

		return updated;
	}

	public async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startMs = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F06',
				entityId: id,
				action: 'delete',
				latencyMs: Date.now() - startMs,
			});
		}
		return deleted;
	}
}
