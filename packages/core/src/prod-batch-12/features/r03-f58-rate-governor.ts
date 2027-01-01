import { createHash } from 'node:crypto';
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

export const RATE_GOVERNOR_EVENT_TYPE =
	'com.kestrel.r03.distributed_rate_limit_concurrency_governor.v1';

export class RateGovernorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'RateGovernorError';
	}
}

export const CreateRateGovernorSchema = z.object({
	upstreamTarget: z.enum(['stripe', 'salesforce', 'gmail', 'openai', 'custom']),
	upstreamApiKeyRaw: z.string().min(8).max(512),
	targetRpsLimit: z.number().int().min(1).max(10000).default(10),
	maxConcurrency: z.number().int().min(1).max(1000).default(50),
	activeWorkers: z.number().int().min(1).max(5000).default(10),
	requestedRps: z.number().int().min(1).max(10000).default(10),
	priority: z.enum(['critical', 'high', 'normal', 'low']).default('normal'),
	queueOnThrottle: z.boolean().default(true),
	retryAfterSeconds: z.number().int().min(0).max(3600).default(0),
});

export const UpdateRateGovernorSchema = z.object({
	version: z.number().int().min(1),
	targetRpsLimit: z.number().int().min(1).max(10000).optional(),
	retryAfterSeconds: z.number().int().min(0).max(3600).optional(),
	governorStatus: z.enum(['active', 'throttled', 'paused']),
});

export type CreateRateGovernorInput = z.infer<typeof CreateRateGovernorSchema>;
export type UpdateRateGovernorInput = z.infer<typeof UpdateRateGovernorSchema>;

export interface RateGovernorPayload {
	upstreamTarget: 'stripe' | 'salesforce' | 'gmail' | 'openai' | 'custom';
	apiKeyHash: string;
	targetRpsLimit: number;
	maxConcurrency: number;
	activeWorkers: number;
	requestedRps: number;
	effectiveRps: number;
	queuedWorkers: number;
	upstream429Storms: number;
	priority: 'critical' | 'high' | 'normal' | 'low';
	queueOnThrottle: boolean;
	retryAfterSeconds: number;
	governorStatus: 'active' | 'throttled' | 'paused';
	policyDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function hashUpstreamApiKey(rawKey: string): string {
	return createHash('sha256').update(rawKey, 'utf8').digest('hex');
}

export class RateGovernorService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch12FeatureRepository<RateGovernorPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateRateGovernorInput,
	): Promise<{
		record: FeatureStateRow<RateGovernorPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateRateGovernorSchema.parse(rawInput);

		if (
			(input.requestedRps > input.targetRpsLimit || input.activeWorkers > input.maxConcurrency) &&
			!input.queueOnThrottle
		) {
			throw new RateGovernorError(
				429,
				'UPSTREAM_RATE_LIMIT_THROTTLED',
				`Request throttled for ${input.upstreamTarget}: requestedRps=${input.requestedRps} (limit=${input.targetRpsLimit}), activeWorkers=${input.activeWorkers} (max=${input.maxConcurrency}), queueOnThrottle=false.`,
			);
		}

		const apiKeyHash = hashUpstreamApiKey(input.upstreamApiKeyRaw);

		const computeGovernance = () => {
			const effectiveRps = Math.min(input.requestedRps, input.targetRpsLimit);
			const queuedWorkers = Math.max(0, input.activeWorkers - input.maxConcurrency);
			const isThrottled =
				input.requestedRps > input.targetRpsLimit || input.activeWorkers > input.maxConcurrency;
			const governorStatus: 'active' | 'throttled' = isThrottled ? 'throttled' : 'active';
			const policyDigestSha256 = sha256Canonical({
				upstreamTarget: input.upstreamTarget,
				apiKeyHash,
				targetRpsLimit: input.targetRpsLimit,
				maxConcurrency: input.maxConcurrency,
				activeWorkers: input.activeWorkers,
				requestedRps: input.requestedRps,
				effectiveRps,
				queuedWorkers,
				priority: input.priority,
				queueOnThrottle: input.queueOnThrottle,
				retryAfterSeconds: input.retryAfterSeconds,
				governorStatus,
			});

			return {
				effectiveRps,
				queuedWorkers,
				governorStatus,
				policyDigestSha256,
			};
		};

		const { result: governance, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => computeGovernance(),
			() => computeGovernance(),
		);

		const cloudEvent = buildCloudEventEnvelope({
			type: RATE_GOVERNOR_EVENT_TYPE,
			source: '/nrj8n/governance/distributed-rate-governor',
			subject: input.upstreamTarget,
			tenantId: principal.tenantId,
			data: {
				upstreamTarget: input.upstreamTarget,
				apiKeyHash,
				targetRpsLimit: input.targetRpsLimit,
				maxConcurrency: input.maxConcurrency,
				activeWorkers: input.activeWorkers,
				requestedRps: input.requestedRps,
				effectiveRps: governance.effectiveRps,
				queuedWorkers: governance.queuedWorkers,
				upstream429Storms: 0,
				priority: input.priority,
				queueOnThrottle: input.queueOnThrottle,
				retryAfterSeconds: input.retryAfterSeconds,
				governorStatus: governance.governorStatus,
				policyDigestSha256: governance.policyDigestSha256,
				degradedFallbackUsed,
			},
		});

		const payload: RateGovernorPayload = {
			upstreamTarget: input.upstreamTarget,
			apiKeyHash,
			targetRpsLimit: input.targetRpsLimit,
			maxConcurrency: input.maxConcurrency,
			activeWorkers: input.activeWorkers,
			requestedRps: input.requestedRps,
			effectiveRps: governance.effectiveRps,
			queuedWorkers: governance.queuedWorkers,
			upstream429Storms: 0,
			priority: input.priority,
			queueOnThrottle: input.queueOnThrottle,
			retryAfterSeconds: input.retryAfterSeconds,
			governorStatus: governance.governorStatus,
			policyDigestSha256: governance.policyDigestSha256,
			degradedFallbackUsed,
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F58',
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
	): Promise<ReadonlyArray<FeatureStateRow<RateGovernorPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<RateGovernorPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateRateGovernorInput,
	): Promise<{ record: FeatureStateRow<RateGovernorPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateRateGovernorSchema.parse(rawInput);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextTargetRpsLimit = input.targetRpsLimit ?? existing.payload.targetRpsLimit;
		const nextRetryAfterSeconds = input.retryAfterSeconds ?? existing.payload.retryAfterSeconds;
		const nextEffectiveRps = Math.min(existing.payload.requestedRps, nextTargetRpsLimit);
		const nextPolicyDigestSha256 = sha256Canonical({
			upstreamTarget: existing.payload.upstreamTarget,
			apiKeyHash: existing.payload.apiKeyHash,
			targetRpsLimit: nextTargetRpsLimit,
			maxConcurrency: existing.payload.maxConcurrency,
			activeWorkers: existing.payload.activeWorkers,
			requestedRps: existing.payload.requestedRps,
			effectiveRps: nextEffectiveRps,
			queuedWorkers: existing.payload.queuedWorkers,
			priority: existing.payload.priority,
			queueOnThrottle: existing.payload.queueOnThrottle,
			retryAfterSeconds: nextRetryAfterSeconds,
			governorStatus: input.governorStatus,
		});

		const nextPayload: RateGovernorPayload = {
			...existing.payload,
			targetRpsLimit: nextTargetRpsLimit,
			retryAfterSeconds: nextRetryAfterSeconds,
			effectiveRps: nextEffectiveRps,
			governorStatus: input.governorStatus,
			policyDigestSha256: nextPolicyDigestSha256,
			cloudEvent: buildCloudEventEnvelope({
				type: RATE_GOVERNOR_EVENT_TYPE,
				source: '/nrj8n/governance/distributed-rate-governor',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					upstreamTarget: existing.payload.upstreamTarget,
					apiKeyHash: existing.payload.apiKeyHash,
					targetRpsLimit: nextTargetRpsLimit,
					effectiveRps: nextEffectiveRps,
					queuedWorkers: existing.payload.queuedWorkers,
					retryAfterSeconds: nextRetryAfterSeconds,
					governorStatus: input.governorStatus,
					policyDigestSha256: nextPolicyDigestSha256,
				},
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});
		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F58',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F58',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
