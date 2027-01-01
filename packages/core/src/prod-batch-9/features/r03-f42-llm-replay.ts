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

export const LLM_REPLAY_EVENT_TYPE =
	'com.kestrel.r03.cached_llm_deterministic_replay_time_travel_debugger.v1';

export class LlmReplayError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'LlmReplayError';
	}
}

const CachedLlmFrameSchema = z.object({
	stepIndex: z.number().int().min(0),
	modelId: z.string().min(2).max(128),
	promptHash: z.string().min(8).max(128),
	responseText: z.string().min(1).max(8000),
	toolCallsCount: z.number().int().min(0).max(50).default(0),
});

export const CreateLlmReplaySchema = z.object({
	executionId: z.string().min(3).max(128),
	replayFromStep: z.number().int().min(0).default(0),
	frames: z.array(CachedLlmFrameSchema).min(1).max(100),
	simulatedReplayMs: z.number().min(1).max(5000).default(42),
});

export const UpdateLlmReplaySchema = z.object({
	version: z.number().int().min(1),
	replayFromStep: z.number().int().min(0),
	patchedNodeState: z.record(z.string(), z.unknown()).optional(),
});

export type CreateLlmReplayInput = z.infer<typeof CreateLlmReplaySchema>;
export type UpdateLlmReplayInput = z.infer<typeof UpdateLlmReplaySchema>;

export interface LlmReplayPayload {
	executionId: string;
	replayFromStep: number;
	totalSteps: number;
	liveLlmCallsDuringReplay: 0;
	replayTokenCostUsd: 0;
	replayDurationMs: number;
	slaTargetMet: boolean;
	snapshotDigestSha256: string;
	patchedNodeState: Record<string, unknown> | null;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type ReplayInterceptorFn = (params: {
	executionId: string;
	replayFromStep: number;
	frameCount: number;
}) => Promise<{ replayDurationMs: number }>;

export class LlmReplayService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch9FeatureRepository<LlmReplayPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly replayInterceptorFn?: ReplayInterceptorFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateLlmReplayInput,
	): Promise<{
		record: FeatureStateRow<LlmReplayPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateLlmReplaySchema.parse(rawInput);

		if (input.replayFromStep >= input.frames.length) {
			throw new LlmReplayError(
				400,
				'REPLAY_STEP_OUT_OF_BOUNDS',
				`replayFromStep (${input.replayFromStep}) must be less than total frames (${input.frames.length}).`,
			);
		}

		const { result: replayOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			replayDurationMs: number;
		}>(
			async () => {
				if (this.replayInterceptorFn) {
					return await this.replayInterceptorFn({
						executionId: input.executionId,
						replayFromStep: input.replayFromStep,
						frameCount: input.frames.length,
					});
				}
				return { replayDurationMs: input.simulatedReplayMs };
			},
			() => ({ replayDurationMs: 120 }),
		);

		const snapshotDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			executionId: input.executionId,
			replayFromStep: input.replayFromStep,
			frames: input.frames,
		});

		const slaTargetMet = replayOutcome.replayDurationMs < 200;
		const cloudEvent = buildCloudEventEnvelope({
			type: LLM_REPLAY_EVENT_TYPE,
			source: '/nrj8n/workflow-runner/time-travel-debugger',
			subject: input.executionId,
			tenantId: principal.tenantId,
			data: {
				executionId: input.executionId,
				replayFromStep: input.replayFromStep,
				totalSteps: input.frames.length,
				liveLlmCallsDuringReplay: 0,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: LlmReplayPayload = {
			executionId: input.executionId,
			replayFromStep: input.replayFromStep,
			totalSteps: input.frames.length,
			liveLlmCallsDuringReplay: 0,
			replayTokenCostUsd: 0,
			replayDurationMs: replayOutcome.replayDurationMs,
			slaTargetMet,
			snapshotDigestSha256,
			patchedNodeState: null,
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
				featureId: 'R03-F42',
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
	): Promise<ReadonlyArray<FeatureStateRow<LlmReplayPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<LlmReplayPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateLlmReplayInput,
	): Promise<{ record: FeatureStateRow<LlmReplayPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateLlmReplaySchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		if (input.replayFromStep >= existing.payload.totalSteps) {
			throw new LlmReplayError(
				400,
				'REPLAY_STEP_OUT_OF_BOUNDS',
				`replayFromStep (${input.replayFromStep}) must be less than totalSteps (${existing.payload.totalSteps}).`,
			);
		}

		const nextPayload: LlmReplayPayload = {
			...existing.payload,
			replayFromStep: input.replayFromStep,
			patchedNodeState: input.patchedNodeState ?? existing.payload.patchedNodeState,
			snapshotDigestSha256: sha256Canonical({
				prev: existing.payload.snapshotDigestSha256,
				replayFromStep: input.replayFromStep,
				patchedNodeState: input.patchedNodeState ?? null,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: LLM_REPLAY_EVENT_TYPE,
				source: '/nrj8n/workflow-runner/time-travel-debugger',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					replayFromStep: input.replayFromStep,
					statePatched: input.patchedNodeState !== undefined,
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
			featureId: 'R03-F42',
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
				featureId: 'R03-F42',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
