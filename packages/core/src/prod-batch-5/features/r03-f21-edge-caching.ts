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
import type { PostgresBatch5FeatureRepository } from '../db/batch5-postgres-repository';

/**
 * R03-F21 — Edge Caching, Streaming & Latency Optimization
 * - Singleflight request coalescing key digest (SHA-256)
 * - Adaptive LRU/Redis edge cache policy with baseline vs optimized P95 SLA verification (>=40% reduction)
 * - SSE streaming telemetry snapshot builder & [SES-2] circuit-broken edge cache purge with local fallback
 */

export const EDGE_CACHING_EVENT_TYPE =
	'com.kestrel.r03.edge_caching_streaming_latency_optimization.v1' as const;

export const CreateEdgeCachePolicySchema = z.object({
	routePattern: z
		.string()
		.trim()
		.min(2)
		.max(200)
		.regex(/^\/[a-zA-Z0-9/_:-]+$/, 'routePattern must start with /'),
	cacheBackend: z.enum(['adaptive-lru', 'redis-cluster', 'hybrid-edge']).default('hybrid-edge'),
	ttlSeconds: z.number().int().min(5).max(86_400).default(120),
	staleWhileRevalidateSeconds: z.number().int().min(0).max(3600).default(30),
	singleflightEnabled: z.boolean().default(true),
	streamingEnabled: z.boolean().default(true),
	baselineP95Ms: z.number().min(10).max(60_000),
	optimizedP95Ms: z.number().min(1).max(60_000),
});

export const UpdateEdgeCachePolicySchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['active', 'draining', 'bypassed', 'archived']),
	ttlSeconds: z.number().int().min(5).max(86_400).optional(),
	optimizedP95Ms: z.number().min(1).max(60_000).optional(),
});

export type CreateEdgeCachePolicyInput = z.input<typeof CreateEdgeCachePolicySchema>;
export type UpdateEdgeCachePolicyInput = z.input<typeof UpdateEdgeCachePolicySchema>;

export interface EdgeCachePolicyPayload {
	readonly routePattern: string;
	readonly cacheBackend: 'adaptive-lru' | 'redis-cluster' | 'hybrid-edge';
	readonly ttlSeconds: number;
	readonly staleWhileRevalidateSeconds: number;
	readonly singleflightEnabled: boolean;
	readonly singleflightKeySha256: string;
	readonly streamingEnabled: boolean;
	readonly baselineP95Ms: number;
	readonly optimizedP95Ms: number;
	readonly latencyReductionPercent: number;
	readonly slaTargetMet: boolean;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class EdgeCachingError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'EdgeCachingError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

export function computeLatencyReductionPercent(
	baselineP95Ms: number,
	optimizedP95Ms: number,
): number {
	if (baselineP95Ms <= 0) return 0;
	const reduction = ((baselineP95Ms - optimizedP95Ms) / baselineP95Ms) * 100;
	return Math.round(reduction * 100) / 100;
}

export function formatEdgeSseFrame(event: string, data: Record<string, unknown>): string {
	return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

export class EdgeCachingService {
	private readonly repo: PostgresBatch5FeatureRepository<EdgeCachePolicyPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly primeEdgeCacheFn?: (routePattern: string, ttlSeconds: number) => Promise<void>;

	constructor(params: {
		repo: PostgresBatch5FeatureRepository<EdgeCachePolicyPayload>;
		ledger: PostgresUsageLedgerRepository;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		primeEdgeCacheFn?: (routePattern: string, ttlSeconds: number) => Promise<void>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.primeEdgeCacheFn = params.primeEdgeCacheFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateEdgeCachePolicyInput,
	): Promise<{
		record: FeatureStateRow<EdgeCachePolicyPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = performance.now();
		const parsed = CreateEdgeCachePolicySchema.parse(rawInput);

		if (parsed.optimizedP95Ms > parsed.baselineP95Ms) {
			throw new EdgeCachingError(
				400,
				'INVALID_LATENCY_BENCHMARK',
				'optimizedP95Ms cannot exceed baselineP95Ms for an optimization run.',
			);
		}

		const singleflightKeySha256 = sha256Canonical({
			tenantId: principal.tenantId,
			routePattern: parsed.routePattern,
			cacheBackend: parsed.cacheBackend,
		});
		const latencyReductionPercent = computeLatencyReductionPercent(
			parsed.baselineP95Ms,
			parsed.optimizedP95Ms,
		);
		const slaTargetMet = latencyReductionPercent >= 40;

		let degradedFallbackUsed = false;
		if (this.primeEdgeCacheFn) {
			const result = await this.circuitBreaker.execute(
				async () => {
					await this.primeEdgeCacheFn?.(parsed.routePattern, parsed.ttlSeconds);
					return true;
				},
				() => {
					degradedFallbackUsed = true;
					return false;
				},
			);
			if (result.degradedFallbackUsed) {
				degradedFallbackUsed = true;
			}
		}

		const cloudEvent = buildCloudEventEnvelope({
			type: EDGE_CACHING_EVENT_TYPE,
			source: `/nrj8n/tenants/${principal.tenantId}/perf/edge-cache`,
			subject: parsed.routePattern,
			tenantId: principal.tenantId,
			data: {
				routePattern: parsed.routePattern,
				cacheBackend: parsed.cacheBackend,
				latencyReductionPercent,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: EdgeCachePolicyPayload = {
			routePattern: parsed.routePattern,
			cacheBackend: parsed.cacheBackend,
			ttlSeconds: parsed.ttlSeconds,
			staleWhileRevalidateSeconds: parsed.staleWhileRevalidateSeconds,
			singleflightEnabled: parsed.singleflightEnabled,
			singleflightKeySha256,
			streamingEnabled: parsed.streamingEnabled,
			baselineP95Ms: parsed.baselineP95Ms,
			optimizedP95Ms: parsed.optimizedP95Ms,
			latencyReductionPercent,
			slaTargetMet,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			singleflightKeySha256,
			latencyReductionPercent,
		});

		const created = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: degradedFallbackUsed ? 'degraded' : 'active',
			payload,
			auditChecksum,
		});

		const latencyMs = Math.max(0.01, Math.round((performance.now() - startedAt) * 100) / 100);
		if (!created.deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				featureId: 'R03-F21',
				actorId: principal.actorId,
				action: 'edge_cache.create',
				entityId: created.record.id,
				latencyMs,
			});
		}

		return { record: created.record, deduplicated: created.deduplicated, latencyMs };
	}

	public async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateEdgeCachePolicyInput,
	): Promise<{ record: FeatureStateRow<EdgeCachePolicyPayload>; latencyMs: number }> {
		const startedAt = performance.now();
		const parsed = UpdateEdgeCachePolicySchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new EdgeCachingError(404, 'EDGE_CACHE_POLICY_NOT_FOUND', `Policy ${id} not found.`);
		}

		const nextOptimized = parsed.optimizedP95Ms ?? existing.payload.optimizedP95Ms;
		if (nextOptimized > existing.payload.baselineP95Ms) {
			throw new EdgeCachingError(
				400,
				'INVALID_LATENCY_BENCHMARK',
				'optimizedP95Ms cannot exceed baselineP95Ms.',
			);
		}
		const latencyReductionPercent = computeLatencyReductionPercent(
			existing.payload.baselineP95Ms,
			nextOptimized,
		);

		const nextPayload: EdgeCachePolicyPayload = {
			...existing.payload,
			ttlSeconds: parsed.ttlSeconds ?? existing.payload.ttlSeconds,
			optimizedP95Ms: nextOptimized,
			latencyReductionPercent,
			slaTargetMet: latencyReductionPercent >= 40,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			id,
			version: parsed.version + 1,
			status: parsed.status,
			ttlSeconds: nextPayload.ttlSeconds,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: parsed.version,
			status: parsed.status,
			payload: nextPayload,
			auditChecksum,
		});

		const latencyMs = Math.max(0.01, Math.round((performance.now() - startedAt) * 100) / 100);
		await this.ledger.append({
			tenantId: principal.tenantId,
			featureId: 'R03-F21',
			actorId: principal.actorId,
			action: 'edge_cache.update',
			entityId: id,
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	public async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = performance.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(0.01, Math.round((performance.now() - startedAt) * 100) / 100);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				featureId: 'R03-F21',
				actorId: principal.actorId,
				action: 'edge_cache.delete',
				entityId: id,
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
