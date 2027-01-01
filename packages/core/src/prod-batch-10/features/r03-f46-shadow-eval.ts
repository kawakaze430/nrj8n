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

export const SHADOW_EVAL_EVENT_TYPE =
	'com.kestrel.r03.shadow_mode_production_replay_prompt_model_eval_diff.v1';

export class ShadowEvalError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'ShadowEvalError';
	}
}

export const CreateShadowEvalSchema = z.object({
	workflowId: z.string().min(3).max(128),
	baselineModel: z.string().min(2).max(128),
	candidateModel: z.string().min(2).max(128),
	triggerCount: z.number().int().min(1).max(5000).default(1000),
	allowExternalWrites: z.boolean().default(false),
	passRateThreshold: z.number().min(0.5).max(1).default(0.95),
	observedPassRate: z.number().min(0).max(1).default(0.98),
	baselineCostUsd: z.number().min(0).max(10000).default(12.5),
	candidateCostUsd: z.number().min(0).max(10000).default(4.2),
	baselineP95Ms: z.number().positive().max(60000).default(850),
	candidateP95Ms: z.number().positive().max(60000).default(420),
	jsonValidityRate: z.number().min(0).max(1).default(0.995),
});

export const UpdateShadowEvalSchema = z.object({
	version: z.number().int().min(1),
	promotionStatus: z.enum(['shadow-pending', 'promoted', 'rejected']),
	observedPassRate: z.number().min(0).max(1).optional(),
});

export type CreateShadowEvalInput = z.infer<typeof CreateShadowEvalSchema>;
export type UpdateShadowEvalInput = z.infer<typeof UpdateShadowEvalSchema>;

export interface ShadowEvalPayload {
	workflowId: string;
	baselineModel: string;
	candidateModel: string;
	triggerCount: number;
	externalSideEffects: 0;
	passRateThreshold: number;
	observedPassRate: number;
	costDeltaPercent: number;
	latencyDeltaMs: number;
	jsonValidityRate: number;
	promotionEligible: boolean;
	promotionStatus: 'shadow-pending' | 'promoted' | 'rejected';
	evalDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type EvalJudgeFn = (params: {
	workflowId: string;
	candidateModel: string;
	triggerCount: number;
}) => Promise<{ observedPassRate: number; jsonValidityRate: number }>;

export class ShadowEvalService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch10FeatureRepository<ShadowEvalPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly evalJudgeFn?: EvalJudgeFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateShadowEvalInput,
	): Promise<{
		record: FeatureStateRow<ShadowEvalPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateShadowEvalSchema.parse(rawInput);

		if (input.allowExternalWrites) {
			throw new ShadowEvalError(
				403,
				'SHADOW_EXTERNAL_WRITES_FORBIDDEN',
				'Shadow-mode replay must stub external write sinks (allowExternalWrites must be false).',
			);
		}

		const { result: judged, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			observedPassRate: number;
			jsonValidityRate: number;
		}>(
			async () => {
				if (this.evalJudgeFn) {
					return await this.evalJudgeFn({
						workflowId: input.workflowId,
						candidateModel: input.candidateModel,
						triggerCount: input.triggerCount,
					});
				}
				return {
					observedPassRate: input.observedPassRate,
					jsonValidityRate: input.jsonValidityRate,
				};
			},
			() => ({
				observedPassRate: input.observedPassRate,
				jsonValidityRate: input.jsonValidityRate,
			}),
		);

		const costDeltaPercent =
			input.baselineCostUsd > 0
				? Number(
						(
							((input.candidateCostUsd - input.baselineCostUsd) / input.baselineCostUsd) *
							100
						).toFixed(2),
					)
				: 0;
		const latencyDeltaMs = Number((input.candidateP95Ms - input.baselineP95Ms).toFixed(2));
		const promotionEligible = judged.observedPassRate >= input.passRateThreshold;

		const evalDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			baselineModel: input.baselineModel,
			candidateModel: input.candidateModel,
			triggerCount: input.triggerCount,
			observedPassRate: judged.observedPassRate,
			costDeltaPercent,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: SHADOW_EVAL_EVENT_TYPE,
			source: '/nrj8n/workflow-runner/shadow-eval',
			subject: input.workflowId,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				triggerCount: input.triggerCount,
				externalSideEffects: 0,
				promotionEligible,
				costDeltaPercent,
				degradedFallbackUsed,
			},
		});

		const payload: ShadowEvalPayload = {
			workflowId: input.workflowId,
			baselineModel: input.baselineModel,
			candidateModel: input.candidateModel,
			triggerCount: input.triggerCount,
			externalSideEffects: 0,
			passRateThreshold: input.passRateThreshold,
			observedPassRate: judged.observedPassRate,
			costDeltaPercent,
			latencyDeltaMs,
			jsonValidityRate: judged.jsonValidityRate,
			promotionEligible,
			promotionStatus: 'shadow-pending',
			evalDigestSha256,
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
				featureId: 'R03-F46',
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
	): Promise<ReadonlyArray<FeatureStateRow<ShadowEvalPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<ShadowEvalPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateShadowEvalInput,
	): Promise<{ record: FeatureStateRow<ShadowEvalPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateShadowEvalSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextPassRate = input.observedPassRate ?? existing.payload.observedPassRate;
		const eligible = nextPassRate >= existing.payload.passRateThreshold;
		if (input.promotionStatus === 'promoted' && !eligible) {
			throw new ShadowEvalError(
				409,
				'PROMOTION_THRESHOLD_NOT_MET',
				`Cannot promote workflow: observedPassRate (${nextPassRate}) is below threshold (${existing.payload.passRateThreshold}).`,
			);
		}

		const nextPayload: ShadowEvalPayload = {
			...existing.payload,
			observedPassRate: nextPassRate,
			promotionEligible: eligible,
			promotionStatus: input.promotionStatus,
			evalDigestSha256: sha256Canonical({
				prev: existing.payload.evalDigestSha256,
				promotionStatus: input.promotionStatus,
				observedPassRate: nextPassRate,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: SHADOW_EVAL_EVENT_TYPE,
				source: '/nrj8n/workflow-runner/shadow-eval',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					promotionStatus: input.promotionStatus,
					promotionEligible: eligible,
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
			featureId: 'R03-F46',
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
				featureId: 'R03-F46',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
