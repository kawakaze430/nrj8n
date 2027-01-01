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
import type { PostgresBatch13FeatureRepository } from '../db/batch13-postgres-repository';

export const SEMANTIC_DEDUP_EVENT_TYPE =
	'com.kestrel.r03.semantic_event_deduplication_idempotency_window.v1';

export class SemanticDedupError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SemanticDedupError';
	}
}

export const CreateSemanticDedupSchema = z.object({
	triggerId: z.string().min(3).max(128),
	mode: z.enum(['exact_key', 'semantic_hash']).default('semantic_hash'),
	windowMinutes: z.number().int().min(1).max(43200).default(1440),
	volatileFields: z.array(z.string().min(1).max(64)).default(['timestamp', 'nonce', 'requestId']),
	eventPayload: z.record(z.string(), z.unknown()),
	totalDeliveriesObserved: z.number().int().min(1).max(1_000_000).default(1),
	duplicateDeliveriesSuppressed: z.number().int().min(0).max(1_000_000).default(0),
});

export const UpdateSemanticDedupSchema = z.object({
	version: z.number().int().min(1),
	windowMinutes: z.number().int().min(1).max(43200).optional(),
	additionalSuppressedCount: z.number().int().min(0).max(100000).default(0),
	gateStatus: z.enum(['active', 'paused', 'archived']),
});

export type CreateSemanticDedupInput = z.infer<typeof CreateSemanticDedupSchema>;
export type UpdateSemanticDedupInput = z.infer<typeof UpdateSemanticDedupSchema>;

export interface SemanticDedupPayload {
	triggerId: string;
	mode: 'exact_key' | 'semantic_hash';
	windowMinutes: number;
	volatileFields: readonly string[];
	strippedPayload: Record<string, unknown>;
	semanticFingerprintSha256: string;
	totalDeliveriesObserved: number;
	duplicateDeliveriesSuppressed: number;
	dedupHitRatePercent: number;
	gateStatus: 'active' | 'paused' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function stripVolatileFields(value: unknown, volatileSet: ReadonlySet<string>): unknown {
	if (Array.isArray(value)) {
		return value.map((item) => stripVolatileFields(item, volatileSet));
	}
	if (value !== null && typeof value === 'object') {
		const cleaned: Record<string, unknown> = {};
		for (const [key, entryValue] of Object.entries(value as Record<string, unknown>)) {
			if (volatileSet.has(key)) {
				continue;
			}
			cleaned[key] = stripVolatileFields(entryValue, volatileSet);
		}
		return cleaned;
	}
	return value;
}

function computeDedupHitRatePercent(
	duplicateDeliveriesSuppressed: number,
	totalDeliveriesObserved: number,
): number {
	return Number(((duplicateDeliveriesSuppressed / totalDeliveriesObserved) * 100).toFixed(2));
}

export class SemanticDedupService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch13FeatureRepository<SemanticDedupPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateSemanticDedupInput,
	): Promise<{
		record: FeatureStateRow<SemanticDedupPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateSemanticDedupSchema.parse(rawInput);

		if (input.duplicateDeliveriesSuppressed > input.totalDeliveriesObserved) {
			throw new SemanticDedupError(
				400,
				'DEDUP_INVALID_METRICS',
				`duplicateDeliveriesSuppressed (${input.duplicateDeliveriesSuppressed}) cannot exceed totalDeliveriesObserved (${input.totalDeliveriesObserved}).`,
			);
		}

		const volatileSet = new Set(input.volatileFields);
		const computeDedup = () => {
			const strippedPayload = stripVolatileFields(input.eventPayload, volatileSet) as Record<
				string,
				unknown
			>;
			const semanticFingerprintSha256 = sha256Canonical({
				triggerId: input.triggerId,
				strippedPayload,
			});
			const dedupHitRatePercent = computeDedupHitRatePercent(
				input.duplicateDeliveriesSuppressed,
				input.totalDeliveriesObserved,
			);
			return {
				strippedPayload,
				semanticFingerprintSha256,
				dedupHitRatePercent,
			};
		};

		const { result: dedup, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => computeDedup(),
			() => computeDedup(),
		);

		const cloudEvent = buildCloudEventEnvelope({
			type: SEMANTIC_DEDUP_EVENT_TYPE,
			source: '/nrj8n/governance/semantic-event-dedup',
			subject: input.triggerId,
			tenantId: principal.tenantId,
			data: {
				triggerId: input.triggerId,
				mode: input.mode,
				windowMinutes: input.windowMinutes,
				volatileFields: input.volatileFields,
				semanticFingerprintSha256: dedup.semanticFingerprintSha256,
				totalDeliveriesObserved: input.totalDeliveriesObserved,
				duplicateDeliveriesSuppressed: input.duplicateDeliveriesSuppressed,
				dedupHitRatePercent: dedup.dedupHitRatePercent,
				gateStatus: 'active',
				degradedFallbackUsed,
			},
		});

		const payload: SemanticDedupPayload = {
			triggerId: input.triggerId,
			mode: input.mode,
			windowMinutes: input.windowMinutes,
			volatileFields: input.volatileFields,
			strippedPayload: dedup.strippedPayload,
			semanticFingerprintSha256: dedup.semanticFingerprintSha256,
			totalDeliveriesObserved: input.totalDeliveriesObserved,
			duplicateDeliveriesSuppressed: input.duplicateDeliveriesSuppressed,
			dedupHitRatePercent: dedup.dedupHitRatePercent,
			gateStatus: 'active',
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
				featureId: 'R03-F63',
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
	): Promise<ReadonlyArray<FeatureStateRow<SemanticDedupPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<SemanticDedupPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateSemanticDedupInput,
	): Promise<{ record: FeatureStateRow<SemanticDedupPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateSemanticDedupSchema.parse(rawInput);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextWindowMinutes = input.windowMinutes ?? existing.payload.windowMinutes;
		const nextTotalDeliveriesObserved =
			existing.payload.totalDeliveriesObserved + input.additionalSuppressedCount;
		const nextDuplicateDeliveriesSuppressed =
			existing.payload.duplicateDeliveriesSuppressed + input.additionalSuppressedCount;
		const nextDedupHitRatePercent = computeDedupHitRatePercent(
			nextDuplicateDeliveriesSuppressed,
			nextTotalDeliveriesObserved,
		);

		const nextPayload: SemanticDedupPayload = {
			...existing.payload,
			windowMinutes: nextWindowMinutes,
			totalDeliveriesObserved: nextTotalDeliveriesObserved,
			duplicateDeliveriesSuppressed: nextDuplicateDeliveriesSuppressed,
			dedupHitRatePercent: nextDedupHitRatePercent,
			gateStatus: input.gateStatus,
			cloudEvent: buildCloudEventEnvelope({
				type: SEMANTIC_DEDUP_EVENT_TYPE,
				source: '/nrj8n/governance/semantic-event-dedup',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					triggerId: existing.payload.triggerId,
					mode: existing.payload.mode,
					windowMinutes: nextWindowMinutes,
					semanticFingerprintSha256: existing.payload.semanticFingerprintSha256,
					totalDeliveriesObserved: nextTotalDeliveriesObserved,
					duplicateDeliveriesSuppressed: nextDuplicateDeliveriesSuppressed,
					dedupHitRatePercent: nextDedupHitRatePercent,
					gateStatus: input.gateStatus,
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
			featureId: 'R03-F63',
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
				featureId: 'R03-F63',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
