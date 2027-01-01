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
import type { PostgresBatch16FeatureRepository } from '../db/batch16-postgres-repository';

export const OPEN_WEIGHT_AI_EVENT_TYPE =
	'com.kestrel.r03.open_weight_ai_model_strategy_gpu_finetuning.v1';

const APPROVED_COMMERCIAL_MODELS: Record<
	string,
	{ license: 'Apache-2.0' | 'MIT'; costPer1MTokCents: number; minVramGb: number }
> = {
	'Qwen3-4B': { license: 'Apache-2.0', costPer1MTokCents: 4, minVramGb: 8 },
	'Qwen3-8B': { license: 'Apache-2.0', costPer1MTokCents: 8, minVramGb: 16 },
	'Qwen3-30B-A3B': { license: 'Apache-2.0', costPer1MTokCents: 16, minVramGb: 24 },
	'Qwen3-Coder-30B-A3B-Instruct': { license: 'Apache-2.0', costPer1MTokCents: 18, minVramGb: 24 },
	'Qwen3-Coder-480B-A35B-Instruct': {
		license: 'Apache-2.0',
		costPer1MTokCents: 110,
		minVramGb: 320,
	},
	'DeepSeek-V4-Flash': { license: 'MIT', costPer1MTokCents: 50, minVramGb: 320 },
	'GLM-4.7-Flash': { license: 'MIT', costPer1MTokCents: 15, minVramGb: 24 },
};

export class OpenWeightAiError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'OpenWeightAiError';
	}
}

export const CreateOpenWeightAiSchema = z.object({
	deploymentTier: z.enum(['low_cost_l4', 'balanced_l40s', 'max_quality_h100']),
	primaryModel: z.string().min(3).max(64),
	guardrailEnabled: z.boolean().default(true),
	prefixCacheHitRatio: z.number().min(0).max(0.95).default(0.65),
	monthlyRunsThousands: z.number().int().min(1).max(100_000).default(10),
	fineTuningMethod: z
		.enum(['none', 'qlora', 'grpo_daytona', 'teacher_distillation'])
		.default('grpo_daytona'),
});

export const UpdateOpenWeightAiSchema = z.object({
	version: z.number().int().min(1),
	strategyStatus: z.enum(['active', 'benchmarking', 'promoted', 'archived']),
	prefixCacheHitRatio: z.number().min(0).max(0.95),
});

export type CreateOpenWeightAiInput = z.infer<typeof CreateOpenWeightAiSchema>;
export type UpdateOpenWeightAiInput = z.infer<typeof UpdateOpenWeightAiSchema>;

export interface OpenWeightAiPayload {
	deploymentTier: 'low_cost_l4' | 'balanced_l40s' | 'max_quality_h100';
	primaryModel: string;
	modelLicense: 'Apache-2.0' | 'MIT';
	guardrailModel: 'Qwen3Guard-Stream';
	fineTuningMethod: 'none' | 'qlora' | 'grpo_daytona' | 'teacher_distillation';
	prefixCacheHitRatio: number;
	estimatedCostPer1kRunsCents: number;
	projectedGrossMarginPct: number;
	strategyDigestSha256: string;
	strategyStatus: 'active' | 'benchmarking' | 'promoted' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class OpenWeightAiStrategyService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch16FeatureRepository<OpenWeightAiPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateOpenWeightAiInput,
	): Promise<{
		record: FeatureStateRow<OpenWeightAiPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateOpenWeightAiSchema.parse(rawInput);

		if (!input.guardrailEnabled) {
			throw new OpenWeightAiError(
				403,
				'QWEN3GUARD_REQUIRED',
				'Qwen3Guard-Stream prompt-injection & output guardrail is mandatory for production inference.',
			);
		}

		const modelMeta = APPROVED_COMMERCIAL_MODELS[input.primaryModel];
		if (!modelMeta) {
			throw new OpenWeightAiError(
				400,
				'UNAPPROVED_OPEN_WEIGHT_MODEL',
				`Model ${input.primaryModel} is not in the verified Apache-2.0 / MIT commercial allowlist.`,
			);
		}

		const effectiveInputFactor = 1 - input.prefixCacheHitRatio * 0.75;
		const estimatedCostPer1kRunsCents = Math.max(
			20,
			Math.round((modelMeta.costPer1MTokCents * 7.5 * effectiveInputFactor + 2) * 1.1),
		);
		const revenuePer1kRunsCents = 1500;
		const projectedGrossMarginPct = Number(
			(
				((revenuePer1kRunsCents - estimatedCostPer1kRunsCents) / revenuePer1kRunsCents) *
				100
			).toFixed(1),
		);

		const degraded = this.circuitBreaker.getState() === 'OPEN';
		const digest = sha256Canonical({
			tenantId: principal.tenantId,
			deploymentTier: input.deploymentTier,
			primaryModel: input.primaryModel,
			fineTuningMethod: input.fineTuningMethod,
		});

		const payload: OpenWeightAiPayload = {
			deploymentTier: input.deploymentTier,
			primaryModel: input.primaryModel,
			modelLicense: modelMeta.license,
			guardrailModel: 'Qwen3Guard-Stream',
			fineTuningMethod: input.fineTuningMethod,
			prefixCacheHitRatio: input.prefixCacheHitRatio,
			estimatedCostPer1kRunsCents,
			projectedGrossMarginPct,
			strategyDigestSha256: digest,
			strategyStatus: degraded ? 'benchmarking' : 'active',
			degradedFallbackUsed: degraded,
			cloudEvent: buildCloudEventEnvelope({
				type: OPEN_WEIGHT_AI_EVENT_TYPE,
				source: `/nrj8n/tenants/${principal.tenantId}/open-weight-ai`,
				subject: input.primaryModel,
				tenantId: principal.tenantId,
				data: {
					deploymentTier: input.deploymentTier,
					primaryModel: input.primaryModel,
					estimatedCostPer1kRunsCents,
				},
			}),
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F79',
				entityId: row.id,
				action: 'open_weight_strategy_create',
				latencyMs: Math.max(1, Date.now() - startedAt),
			});
		}

		return { record: row, deduplicated, latencyMs: Math.max(1, Date.now() - startedAt) };
	}

	async list(tenantId: string, limit = 50): Promise<Array<FeatureStateRow<OpenWeightAiPayload>>> {
		return await this.repo.listByTenant(tenantId, limit);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<OpenWeightAiPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateOpenWeightAiInput,
	): Promise<FeatureStateRow<OpenWeightAiPayload>> {
		const input = UpdateOpenWeightAiSchema.parse(rawInput);
		const current = await this.repo.findById(principal.tenantId, id);
		if (!current) {
			throw new OpenWeightAiError(404, 'STRATEGY_NOT_FOUND', `Strategy ${id} not found`);
		}
		return await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current.payload,
				strategyStatus: input.strategyStatus,
				prefixCacheHitRatio: input.prefixCacheHitRatio,
			},
		});
	}

	async remove(tenantId: string, id: string): Promise<boolean> {
		return await this.repo.deleteById(tenantId, id);
	}
}
