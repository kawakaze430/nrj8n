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
import type { PostgresBatch5FeatureRepository } from '../db/batch5-postgres-repository';

/**
 * R03-F25 — R16 Feature Flags & Controlled Rollout SDK
 * - Deterministic SHA-256 sticky bucketing in basis points (0..9999)
 * - Variant weight sum enforcement (exact 100%) and emergency kill-switch
 * - [SES-2] circuit-broken GrowthBook/R16 sync with local deterministic fallback
 */

export const FEATURE_FLAGS_EVENT_TYPE =
	'com.kestrel.r03.r16_feature_flags_controlled_rollout_sdk.v1' as const;

export const FlagVariantSchema = z.object({
	key: z.string().trim().min(1).max(64),
	weightPercent: z.number().int().min(0).max(100),
});

export const CreateFeatureFlagSchema = z.object({
	flagKey: z
		.string()
		.trim()
		.min(2)
		.max(128)
		.regex(/^[a-z0-9_.-]+$/),
	rolloutPercent: z.number().int().min(0).max(100),
	killSwitch: z.boolean().default(false),
	salt: z.string().trim().min(4).max(64).default('nrj8n-r16-v1'),
	variants: z.array(FlagVariantSchema).min(1).max(8),
	sampleSubjectId: z.string().trim().min(1).max(128).default('subject-preview-01'),
});

export const UpdateFeatureFlagSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['active', 'paused', 'killed', 'archived']),
	rolloutPercent: z.number().int().min(0).max(100).optional(),
	killSwitch: z.boolean().optional(),
});

export type FlagVariant = z.infer<typeof FlagVariantSchema>;
export type CreateFeatureFlagInput = z.input<typeof CreateFeatureFlagSchema>;
export type UpdateFeatureFlagInput = z.input<typeof UpdateFeatureFlagSchema>;

export interface StickyBucketEvaluation {
	readonly bucketBps: number;
	readonly inRollout: boolean;
	readonly assignedVariant: string | null;
	readonly evalLatencyMs: number;
}

export interface FeatureFlagPayload {
	readonly flagKey: string;
	readonly rolloutPercent: number;
	readonly killSwitch: boolean;
	readonly salt: string;
	readonly variants: readonly FlagVariant[];
	readonly sampleSubjectId: string;
	readonly sampleEvaluation: StickyBucketEvaluation;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class FeatureFlagError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'FeatureFlagError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

export function evaluateStickyBucket(
	tenantId: string,
	flagKey: string,
	subjectId: string,
	salt: string,
	rolloutPercent: number,
	killSwitch: boolean,
	variants: readonly { key: string; weightPercent: number }[],
): StickyBucketEvaluation {
	const startMs = Date.now();
	const digest = createHash('sha256')
		.update(`${tenantId}:${flagKey}:${subjectId}:${salt}`)
		.digest();
	const bucketBps = digest.readUInt32BE(0) % 10000;

	if (killSwitch || rolloutPercent <= 0 || variants.length === 0) {
		return {
			bucketBps,
			inRollout: false,
			assignedVariant: null,
			evalLatencyMs: Math.max(0, Date.now() - startMs),
		};
	}

	const rolloutThresholdBps = rolloutPercent * 100;
	const inRollout = bucketBps < rolloutThresholdBps;
	if (!inRollout) {
		return {
			bucketBps,
			inRollout: false,
			assignedVariant: null,
			evalLatencyMs: Math.max(0, Date.now() - startMs),
		};
	}

	const variantBucketBps = digest.readUInt32BE(4) % 10000;
	let cumulativeBps = 0;
	let assignedVariant: string | null = null;

	for (const variant of variants) {
		cumulativeBps += variant.weightPercent * 100;
		if (variantBucketBps < cumulativeBps) {
			assignedVariant = variant.key;
			break;
		}
	}

	if (assignedVariant === null) {
		assignedVariant = variants[variants.length - 1]?.key ?? null;
	}

	return {
		bucketBps,
		inRollout: true,
		assignedVariant,
		evalLatencyMs: Math.max(0, Date.now() - startMs),
	};
}

function assertVariantWeightsSumTo100(variants: readonly FlagVariant[]): void {
	const totalWeight = variants.reduce((sum, variant) => sum + variant.weightPercent, 0);
	if (totalWeight !== 100) {
		throw new FeatureFlagError(
			400,
			'INVALID_VARIANT_WEIGHTS',
			`Variant weightPercent values must sum to exactly 100 (received ${totalWeight}).`,
		);
	}
}

export class FeatureFlagService {
	private readonly repo: PostgresBatch5FeatureRepository<FeatureFlagPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly syncFlagFn?: (flagKey: string) => Promise<void>;

	constructor(params: {
		repo: PostgresBatch5FeatureRepository<FeatureFlagPayload>;
		ledger: PostgresUsageLedgerRepository;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		syncFlagFn?: (flagKey: string) => Promise<void>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.syncFlagFn = params.syncFlagFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateFeatureFlagInput,
	): Promise<{
		record: FeatureStateRow<FeatureFlagPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		const input = CreateFeatureFlagSchema.parse(rawInput);
		assertVariantWeightsSumTo100(input.variants);

		const sampleEvaluation = evaluateStickyBucket(
			principal.tenantId,
			input.flagKey,
			input.sampleSubjectId,
			input.salt,
			input.rolloutPercent,
			input.killSwitch,
			input.variants,
		);

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				if (this.syncFlagFn) {
					await this.syncFlagFn(input.flagKey);
				}
				return 'synced';
			},
			() => 'local-deterministic-fallback',
		);

		const status = input.killSwitch ? 'killed' : 'active';
		const cloudEvent = buildCloudEventEnvelope({
			type: FEATURE_FLAGS_EVENT_TYPE,
			source: '/nrj8n/flags/r16-sdk',
			subject: input.flagKey,
			tenantId: principal.tenantId,
			data: {
				flagKey: input.flagKey,
				rolloutPercent: input.rolloutPercent,
				killSwitch: input.killSwitch,
				variantCount: input.variants.length,
				sampleBucketBps: sampleEvaluation.bucketBps,
			},
		});

		const payload: FeatureFlagPayload = {
			flagKey: input.flagKey,
			rolloutPercent: input.rolloutPercent,
			killSwitch: input.killSwitch,
			salt: input.salt,
			variants: input.variants,
			sampleSubjectId: input.sampleSubjectId,
			sampleEvaluation,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			flagKey: input.flagKey,
			rolloutPercent: input.rolloutPercent,
			killSwitch: input.killSwitch,
			variants: input.variants,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status,
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F25',
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return { record, deduplicated, degradedFallbackUsed };
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<FeatureFlagPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<FeatureFlagPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateFeatureFlagInput,
	): Promise<FeatureStateRow<FeatureFlagPayload> | null> {
		const startMs = Date.now();
		const input = UpdateFeatureFlagSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const nextRolloutPercent = input.rolloutPercent ?? existing.payload.rolloutPercent;
		const nextKillSwitch =
			input.killSwitch ?? (input.status === 'killed' ? true : existing.payload.killSwitch);

		const sampleEvaluation = evaluateStickyBucket(
			principal.tenantId,
			existing.payload.flagKey,
			existing.payload.sampleSubjectId,
			existing.payload.salt,
			nextRolloutPercent,
			nextKillSwitch,
			existing.payload.variants,
		);

		const nextPayload: FeatureFlagPayload = {
			...existing.payload,
			rolloutPercent: nextRolloutPercent,
			killSwitch: nextKillSwitch,
			sampleEvaluation,
		};

		const auditChecksum = sha256Canonical({
			id,
			tenantId: principal.tenantId,
			status: input.status,
			rolloutPercent: nextRolloutPercent,
			killSwitch: nextKillSwitch,
			version: input.version + 1,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.status,
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F25',
			entityId: id,
			action: 'update',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return updated;
	}

	public async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startMs = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F25',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startMs),
			});
		}
		return deleted;
	}

	public async evaluateForSubject(
		principal: { tenantId: string; actorId: string },
		id: string,
		subjectId: string,
	): Promise<StickyBucketEvaluation | null> {
		const startMs = Date.now();
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const isActive = existing.status === 'active';
		const evaluation = evaluateStickyBucket(
			principal.tenantId,
			existing.payload.flagKey,
			subjectId,
			existing.payload.salt,
			existing.payload.rolloutPercent,
			existing.payload.killSwitch || !isActive,
			existing.payload.variants,
		);

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F25',
			entityId: id,
			action: 'evaluate',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return evaluation;
	}
}
