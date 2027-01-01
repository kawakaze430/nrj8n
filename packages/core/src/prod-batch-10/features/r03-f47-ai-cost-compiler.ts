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
import type { PostgresBatch10FeatureRepository } from '../db/batch10-postgres-repository';

export const AI_COST_COMPILER_EVENT_TYPE =
	'com.kestrel.r03.deterministic_first_ai_cost_compiler_llm_regex_slm.v1';

export class AiCostCompilerError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AiCostCompilerError';
	}
}

export const CreateAiCostCompilationSchema = z.object({
	nodeId: z.string().min(2).max(128),
	sourceLlmModel: z.string().min(2).max(128),
	targetStrategy: z.enum(['jsonata', 'regex', 'qwen3-4b-lora']),
	sampleRunCount: z.number().int().min(100).max(50000).default(500),
	parityScore: z.number().min(0).max(1).default(0.994),
	baselineMonthlyUsd: z.number().positive().max(1000000).default(2400),
	compiledMonthlyUsd: z.number().min(0).max(1000000).default(480),
	compiledRuleExpression: z.string().min(1).max(4000).optional(),
});

export const UpdateAiCostCompilationSchema = z.object({
	version: z.number().int().min(1),
	swapStatus: z.enum(['candidate', 'swapped', 'rolled-back']),
	parityScore: z.number().min(0).max(1).optional(),
});

export type CreateAiCostCompilationInput = z.infer<typeof CreateAiCostCompilationSchema>;
export type UpdateAiCostCompilationInput = z.infer<typeof UpdateAiCostCompilationSchema>;

export interface AiCostCompilationPayload {
	nodeId: string;
	sourceLlmModel: string;
	targetStrategy: 'jsonata' | 'regex' | 'qwen3-4b-lora';
	sampleRunCount: number;
	parityScore: number;
	parityVerified: boolean;
	costReductionPercent: number;
	slaTargetMet: boolean;
	swapStatus: 'candidate' | 'swapped' | 'rolled-back';
	ruleDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class AiCostCompilerService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch10FeatureRepository<AiCostCompilationPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly synthesizeRuleFn?: (params: {
			nodeId: string;
			targetStrategy: string;
		}) => Promise<{ parityScore: number }>,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateAiCostCompilationInput,
	): Promise<{
		record: FeatureStateRow<AiCostCompilationPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateAiCostCompilationSchema.parse(rawInput);

		if (input.sampleRunCount < 500) {
			throw new AiCostCompilerError(
				400,
				'INSUFFICIENT_SAMPLE_RUNS',
				`AI cost compiler requires >= 500 historical runs for parity verification (got ${input.sampleRunCount}).`,
			);
		}

		const { result: synthesized, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			parityScore: number;
		}>(
			async () => {
				if (this.synthesizeRuleFn) {
					return await this.synthesizeRuleFn({
						nodeId: input.nodeId,
						targetStrategy: input.targetStrategy,
					});
				}
				return { parityScore: input.parityScore };
			},
			() => ({ parityScore: input.parityScore }),
		);

		const costReductionPercent = Number(
			(
				((input.baselineMonthlyUsd - input.compiledMonthlyUsd) / input.baselineMonthlyUsd) *
				100
			).toFixed(2),
		);
		const parityVerified = synthesized.parityScore >= 0.99;
		const slaTargetMet = parityVerified && costReductionPercent >= 70;

		const ruleDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			nodeId: input.nodeId,
			targetStrategy: input.targetStrategy,
			compiledRuleExpression: input.compiledRuleExpression ?? null,
			parityScore: synthesized.parityScore,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: AI_COST_COMPILER_EVENT_TYPE,
			source: '/nrj8n/ai-nodes/cost-compiler',
			subject: input.nodeId,
			tenantId: principal.tenantId,
			data: {
				nodeId: input.nodeId,
				targetStrategy: input.targetStrategy,
				parityScore: synthesized.parityScore,
				costReductionPercent,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: AiCostCompilationPayload = {
			nodeId: input.nodeId,
			sourceLlmModel: input.sourceLlmModel,
			targetStrategy: input.targetStrategy,
			sampleRunCount: input.sampleRunCount,
			parityScore: synthesized.parityScore,
			parityVerified,
			costReductionPercent,
			slaTargetMet,
			swapStatus: 'candidate',
			ruleDigestSha256,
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
				featureId: 'R03-F47',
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
	): Promise<ReadonlyArray<FeatureStateRow<AiCostCompilationPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<AiCostCompilationPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateAiCostCompilationInput,
	): Promise<{ record: FeatureStateRow<AiCostCompilationPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateAiCostCompilationSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextParity = input.parityScore ?? existing.payload.parityScore;
		const parityVerified = nextParity >= 0.99;
		if (input.swapStatus === 'swapped' && !parityVerified) {
			throw new AiCostCompilerError(
				409,
				'PARITY_GATE_NOT_MET',
				`Cannot swap node to compiled rule: parityScore (${nextParity}) must be >= 0.99.`,
			);
		}

		const nextPayload: AiCostCompilationPayload = {
			...existing.payload,
			parityScore: nextParity,
			parityVerified,
			slaTargetMet: parityVerified && existing.payload.costReductionPercent >= 70,
			swapStatus: input.swapStatus,
			ruleDigestSha256: sha256Canonical({
				prev: existing.payload.ruleDigestSha256,
				swapStatus: input.swapStatus,
				parityScore: nextParity,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: AI_COST_COMPILER_EVENT_TYPE,
				source: '/nrj8n/ai-nodes/cost-compiler',
				subject: id,
				tenantId: principal.tenantId,
				data: { swapStatus: input.swapStatus, parityVerified },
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
			featureId: 'R03-F47',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async delete(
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
				featureId: 'R03-F47',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
