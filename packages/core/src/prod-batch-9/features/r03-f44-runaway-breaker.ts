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
import type { PostgresBatch9FeatureRepository } from '../db/batch9-postgres-repository';

export const RUNAWAY_BREAKER_EVENT_TYPE =
	'com.kestrel.r03.runtime_runaway_loop_dollar_token_circuit_breaker.v1';

export class RunawayBreakerError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'RunawayBreakerError';
	}
}

export const CreateRunawayBreakerSchema = z.object({
	executionId: z.string().min(3).max(128),
	maxSteps: z.number().int().min(1).max(5000).default(100),
	maxRecursionDepth: z.number().int().min(1).max(64).default(8),
	maxWallClockMs: z.number().int().min(1000).max(3600000).default(300000),
	maxBudgetUsd: z.number().positive().max(1000).default(10),
	maxTokens: z.number().int().min(100).max(10000000).default(250000),
	currentSteps: z.number().int().min(0).default(1),
	currentRecursionDepth: z.number().int().min(0).default(1),
	currentSpendUsd: z.number().min(0).default(0),
	currentTokens: z.number().int().min(0).default(0),
	alertChannel: z.enum(['slack', 'email-r25', 'webhook']).default('slack'),
});

export const UpdateRunawayBreakerSchema = z.object({
	version: z.number().int().min(1),
	currentSteps: z.number().int().min(0).optional(),
	currentRecursionDepth: z.number().int().min(0).optional(),
	currentSpendUsd: z.number().min(0).optional(),
	currentTokens: z.number().int().min(0).optional(),
});

export type CreateRunawayBreakerInput = z.infer<typeof CreateRunawayBreakerSchema>;
export type UpdateRunawayBreakerInput = z.infer<typeof UpdateRunawayBreakerSchema>;

export interface RunawayBreakerPayload {
	executionId: string;
	maxSteps: number;
	maxRecursionDepth: number;
	maxWallClockMs: number;
	maxBudgetUsd: number;
	maxTokens: number;
	currentSteps: number;
	currentRecursionDepth: number;
	currentSpendUsd: number;
	currentTokens: number;
	alertChannel: 'slack' | 'email-r25' | 'webhook';
	tripped: boolean;
	breakerState: 'monitoring' | 'suspended';
	haltReason: string | null;
	overBudgetSpendUsd: number;
	haltLatencyMs: number;
	slaTargetMet: boolean;
	alertDelivered: boolean;
	degradedFallbackUsed: boolean;
	policyDigestSha256: string;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type AlertDispatchFn = (params: {
	executionId: string;
	haltReason: string;
	alertChannel: string;
}) => Promise<{ delivered: boolean }>;

export function formatRunawaySseFrame(eventName: string, data: Record<string, unknown>): string {
	return `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
}

interface CeilingEvaluation {
	tripped: boolean;
	breakerState: 'monitoring' | 'suspended';
	haltReason: string | null;
	overBudgetSpendUsd: number;
	haltLatencyMs: number;
	slaTargetMet: boolean;
}

function evaluateRunawayCeilings(params: {
	currentSteps: number;
	maxSteps: number;
	currentRecursionDepth: number;
	maxRecursionDepth: number;
	currentSpendUsd: number;
	maxBudgetUsd: number;
	currentTokens: number;
	maxTokens: number;
}): CeilingEvaluation {
	const evalStartedAt = Date.now();
	let haltReason: string | null = null;

	if (params.currentSteps >= params.maxSteps) {
		haltReason = `Step ceiling reached (${params.currentSteps} >= ${params.maxSteps}).`;
	} else if (params.currentRecursionDepth > params.maxRecursionDepth) {
		haltReason = `Recursion depth exceeded (${params.currentRecursionDepth} > ${params.maxRecursionDepth}).`;
	} else if (params.currentSpendUsd >= params.maxBudgetUsd) {
		haltReason = `Budget ceiling reached (${params.currentSpendUsd} >= ${params.maxBudgetUsd}).`;
	} else if (params.currentTokens >= params.maxTokens) {
		haltReason = `Token ceiling reached (${params.currentTokens} >= ${params.maxTokens}).`;
	}

	const haltLatencyMs = Math.max(0, Date.now() - evalStartedAt);
	const tripped = haltReason !== null;

	return {
		tripped,
		breakerState: tripped ? 'suspended' : 'monitoring',
		haltReason,
		overBudgetSpendUsd: 0,
		haltLatencyMs,
		slaTargetMet: haltLatencyMs < 50,
	};
}

export class RunawayBreakerService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch9FeatureRepository<RunawayBreakerPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly alertDispatchFn?: AlertDispatchFn,
	) {}

	private async dispatchAlertIfTripped(params: {
		executionId: string;
		haltReason: string | null;
		alertChannel: 'slack' | 'email-r25' | 'webhook';
		tripped: boolean;
	}): Promise<{ alertDelivered: boolean; degradedFallbackUsed: boolean }> {
		if (!params.tripped || params.haltReason === null) {
			return { alertDelivered: false, degradedFallbackUsed: false };
		}

		const { result, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			alertDelivered: boolean;
		}>(
			async () => {
				if (this.alertDispatchFn) {
					const dispatchResult = await this.alertDispatchFn({
						executionId: params.executionId,
						haltReason: params.haltReason ?? 'ceiling_exceeded',
						alertChannel: params.alertChannel,
					});
					return { alertDelivered: dispatchResult.delivered };
				}
				return { alertDelivered: true };
			},
			() => ({ alertDelivered: false }),
		);

		return {
			alertDelivered: result.alertDelivered,
			degradedFallbackUsed,
		};
	}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateRunawayBreakerInput,
	): Promise<{
		record: FeatureStateRow<RunawayBreakerPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateRunawayBreakerSchema.parse(rawInput);

		const evaluation = evaluateRunawayCeilings({
			currentSteps: input.currentSteps,
			maxSteps: input.maxSteps,
			currentRecursionDepth: input.currentRecursionDepth,
			maxRecursionDepth: input.maxRecursionDepth,
			currentSpendUsd: input.currentSpendUsd,
			maxBudgetUsd: input.maxBudgetUsd,
			currentTokens: input.currentTokens,
			maxTokens: input.maxTokens,
		});

		const { alertDelivered, degradedFallbackUsed } = await this.dispatchAlertIfTripped({
			executionId: input.executionId,
			haltReason: evaluation.haltReason,
			alertChannel: input.alertChannel,
			tripped: evaluation.tripped,
		});

		const policyDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			executionId: input.executionId,
			maxSteps: input.maxSteps,
			maxRecursionDepth: input.maxRecursionDepth,
			maxWallClockMs: input.maxWallClockMs,
			maxBudgetUsd: input.maxBudgetUsd,
			maxTokens: input.maxTokens,
			currentSteps: input.currentSteps,
			currentRecursionDepth: input.currentRecursionDepth,
			currentSpendUsd: input.currentSpendUsd,
			currentTokens: input.currentTokens,
			tripped: evaluation.tripped,
			haltReason: evaluation.haltReason,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: RUNAWAY_BREAKER_EVENT_TYPE,
			source: '/nrj8n/runtime/runaway-circuit-breaker',
			subject: input.executionId,
			tenantId: principal.tenantId,
			data: {
				executionId: input.executionId,
				tripped: evaluation.tripped,
				breakerState: evaluation.breakerState,
				haltReason: evaluation.haltReason,
				overBudgetSpendUsd: evaluation.overBudgetSpendUsd,
				haltLatencyMs: evaluation.haltLatencyMs,
				slaTargetMet: evaluation.slaTargetMet,
				alertDelivered,
				degradedFallbackUsed,
			},
		});

		const payload: RunawayBreakerPayload = {
			executionId: input.executionId,
			maxSteps: input.maxSteps,
			maxRecursionDepth: input.maxRecursionDepth,
			maxWallClockMs: input.maxWallClockMs,
			maxBudgetUsd: input.maxBudgetUsd,
			maxTokens: input.maxTokens,
			currentSteps: input.currentSteps,
			currentRecursionDepth: input.currentRecursionDepth,
			currentSpendUsd: input.currentSpendUsd,
			currentTokens: input.currentTokens,
			alertChannel: input.alertChannel,
			tripped: evaluation.tripped,
			breakerState: evaluation.breakerState,
			haltReason: evaluation.haltReason,
			overBudgetSpendUsd: evaluation.overBudgetSpendUsd,
			haltLatencyMs: evaluation.haltLatencyMs,
			slaTargetMet: evaluation.slaTargetMet,
			alertDelivered,
			degradedFallbackUsed,
			policyDigestSha256,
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
				featureId: 'R03-F44',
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
	): Promise<ReadonlyArray<FeatureStateRow<RunawayBreakerPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<RunawayBreakerPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateRunawayBreakerInput,
	): Promise<{ record: FeatureStateRow<RunawayBreakerPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateRunawayBreakerSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextSteps = input.currentSteps ?? existing.payload.currentSteps;
		const nextRecursionDepth =
			input.currentRecursionDepth ?? existing.payload.currentRecursionDepth;
		const nextSpendUsd = input.currentSpendUsd ?? existing.payload.currentSpendUsd;
		const nextTokens = input.currentTokens ?? existing.payload.currentTokens;

		const evaluation = evaluateRunawayCeilings({
			currentSteps: nextSteps,
			maxSteps: existing.payload.maxSteps,
			currentRecursionDepth: nextRecursionDepth,
			maxRecursionDepth: existing.payload.maxRecursionDepth,
			currentSpendUsd: nextSpendUsd,
			maxBudgetUsd: existing.payload.maxBudgetUsd,
			currentTokens: nextTokens,
			maxTokens: existing.payload.maxTokens,
		});

		const { alertDelivered, degradedFallbackUsed } = await this.dispatchAlertIfTripped({
			executionId: existing.payload.executionId,
			haltReason: evaluation.haltReason,
			alertChannel: existing.payload.alertChannel,
			tripped: evaluation.tripped,
		});

		const nextPayload: RunawayBreakerPayload = {
			...existing.payload,
			currentSteps: nextSteps,
			currentRecursionDepth: nextRecursionDepth,
			currentSpendUsd: nextSpendUsd,
			currentTokens: nextTokens,
			tripped: evaluation.tripped,
			breakerState: evaluation.breakerState,
			haltReason: evaluation.haltReason,
			overBudgetSpendUsd: evaluation.overBudgetSpendUsd,
			haltLatencyMs: evaluation.haltLatencyMs,
			slaTargetMet: evaluation.slaTargetMet,
			alertDelivered,
			degradedFallbackUsed,
			policyDigestSha256: sha256Canonical({
				prev: existing.payload.policyDigestSha256,
				currentSteps: nextSteps,
				currentRecursionDepth: nextRecursionDepth,
				currentSpendUsd: nextSpendUsd,
				currentTokens: nextTokens,
				tripped: evaluation.tripped,
				haltReason: evaluation.haltReason,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: RUNAWAY_BREAKER_EVENT_TYPE,
				source: '/nrj8n/runtime/runaway-circuit-breaker',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					executionId: existing.payload.executionId,
					tripped: evaluation.tripped,
					breakerState: evaluation.breakerState,
					haltReason: evaluation.haltReason,
					overBudgetSpendUsd: evaluation.overBudgetSpendUsd,
					haltLatencyMs: evaluation.haltLatencyMs,
					slaTargetMet: evaluation.slaTargetMet,
					alertDelivered,
					degradedFallbackUsed,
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
			featureId: 'R03-F44',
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
				featureId: 'R03-F44',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
