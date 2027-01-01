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

export const DURABLE_EXECUTION_EVENT_TYPE =
	'com.kestrel.r03.event_sourced_durable_execution_step_checkpointing.v1';

export class DurableExecutionError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'DurableExecutionError';
	}
}

const StepCheckpointSchema = z.object({
	stepId: z.string().min(1).max(64),
	dependsOn: z.array(z.string().min(1).max(64)).max(16).default([]),
	sideEffectIdempotencyKey: z.string().min(4).max(128),
	status: z.enum(['completed', 'paused_hitl', 'failed_resumable']).default('completed'),
});

export const CreateDurableExecutionSchema = z.object({
	workflowId: z.string().min(3).max(128),
	checkpointSeq: z.number().int().min(1).default(1),
	pauseWindowDays: z.number().int().min(0).max(90).default(30),
	steps: z.array(StepCheckpointSchema).min(1).max(64),
});

export const UpdateDurableExecutionSchema = z.object({
	version: z.number().int().min(1),
	checkpointSeq: z.number().int().min(1),
	resumeFromStepId: z.string().min(1).max(64).optional(),
	executionState: z.enum(['running', 'paused_hitl', 'resumed', 'completed']).optional(),
});

export type CreateDurableExecutionInput = z.infer<typeof CreateDurableExecutionSchema>;
export type UpdateDurableExecutionInput = z.infer<typeof UpdateDurableExecutionSchema>;

export interface DurableExecutionPayload {
	workflowId: string;
	checkpointSeq: number;
	pauseWindowDays: number;
	executionState: 'running' | 'paused_hitl' | 'resumed' | 'completed' | 'wal-buffered';
	topologicalOrder: readonly string[];
	sideEffectDedupKeys: readonly string[];
	duplicateSideEffectsPrevented: number;
	journalChainSha256: string;
	resumeFromStepId: string | null;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type PersistJournalCheckpointFn = (params: {
	workflowId: string;
	checkpointSeq: number;
}) => Promise<{ committed: boolean }>;

export function validateStepDagOrder(
	steps: ReadonlyArray<{ stepId: string; dependsOn: readonly string[] }>,
): { topologicalOrder: string[]; isAcyclic: boolean } {
	const ids = new Set(steps.map((s) => s.stepId));
	const inDegree = new Map<string, number>();
	const adj = new Map<string, string[]>();

	for (const s of steps) {
		inDegree.set(s.stepId, 0);
		adj.set(s.stepId, []);
	}

	for (const s of steps) {
		for (const dep of s.dependsOn) {
			if (!ids.has(dep)) {
				throw new DurableExecutionError(
					400,
					'UNKNOWN_STEP_DEPENDENCY',
					`Step '${s.stepId}' depends on unknown step '${dep}'.`,
				);
			}
			adj.get(dep)?.push(s.stepId);
			inDegree.set(s.stepId, (inDegree.get(s.stepId) ?? 0) + 1);
		}
	}

	const queue: string[] = [];
	for (const [id, deg] of inDegree.entries()) {
		if (deg === 0) {
			queue.push(id);
		}
	}

	const order: string[] = [];
	while (queue.length > 0) {
		const curr = queue.shift();
		if (curr === undefined) {
			break;
		}
		order.push(curr);
		for (const nxt of adj.get(curr) ?? []) {
			const nextDeg = (inDegree.get(nxt) ?? 1) - 1;
			inDegree.set(nxt, nextDeg);
			if (nextDeg === 0) {
				queue.push(nxt);
			}
		}
	}

	return { topologicalOrder: order, isAcyclic: order.length === steps.length };
}

export class DurableExecutionService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch9FeatureRepository<DurableExecutionPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly persistCheckpointFn?: PersistJournalCheckpointFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateDurableExecutionInput,
	): Promise<{
		record: FeatureStateRow<DurableExecutionPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateDurableExecutionSchema.parse(rawInput);

		const dag = validateStepDagOrder(input.steps);
		if (!dag.isAcyclic) {
			throw new DurableExecutionError(
				400,
				'CYCLIC_WORKFLOW_DAG',
				'Durable execution step graph contains a cycle.',
			);
		}

		const dedupKeys = Array.from(new Set(input.steps.map((s) => s.sideEffectIdempotencyKey)));
		const duplicateSideEffectsPrevented = input.steps.length - dedupKeys.length;

		const { result: commitOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			executionState: 'running' | 'paused_hitl' | 'wal-buffered';
		}>(
			async () => {
				if (this.persistCheckpointFn) {
					await this.persistCheckpointFn({
						workflowId: input.workflowId,
						checkpointSeq: input.checkpointSeq,
					});
				}
				const hasPaused = input.steps.some((s) => s.status === 'paused_hitl');
				return { executionState: hasPaused ? 'paused_hitl' : 'running' };
			},
			() => ({ executionState: 'wal-buffered' }),
		);

		const journalChainSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			checkpointSeq: input.checkpointSeq,
			topologicalOrder: dag.topologicalOrder,
			sideEffectDedupKeys: dedupKeys,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: DURABLE_EXECUTION_EVENT_TYPE,
			source: '/nrj8n/workflow-runner/durable-journal',
			subject: input.workflowId,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				checkpointSeq: input.checkpointSeq,
				stepCount: input.steps.length,
				executionState: commitOutcome.executionState,
				degradedFallbackUsed,
			},
		});

		const payload: DurableExecutionPayload = {
			workflowId: input.workflowId,
			checkpointSeq: input.checkpointSeq,
			pauseWindowDays: input.pauseWindowDays,
			executionState: commitOutcome.executionState,
			topologicalOrder: dag.topologicalOrder,
			sideEffectDedupKeys: dedupKeys,
			duplicateSideEffectsPrevented,
			journalChainSha256,
			resumeFromStepId: null,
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
				featureId: 'R03-F41',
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
	): Promise<ReadonlyArray<FeatureStateRow<DurableExecutionPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<DurableExecutionPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateDurableExecutionInput,
	): Promise<{ record: FeatureStateRow<DurableExecutionPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateDurableExecutionSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		if (input.checkpointSeq < existing.payload.checkpointSeq) {
			throw new DurableExecutionError(
				409,
				'CHECKPOINT_SEQ_REGRESSION',
				`Checkpoint sequence ${input.checkpointSeq} cannot regress below ${existing.payload.checkpointSeq}.`,
			);
		}

		const nextPayload: DurableExecutionPayload = {
			...existing.payload,
			checkpointSeq: input.checkpointSeq,
			resumeFromStepId: input.resumeFromStepId ?? existing.payload.resumeFromStepId,
			executionState: input.executionState ?? 'resumed',
			journalChainSha256: sha256Canonical({
				prev: existing.payload.journalChainSha256,
				checkpointSeq: input.checkpointSeq,
				resumeFromStepId: input.resumeFromStepId ?? existing.payload.resumeFromStepId,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: DURABLE_EXECUTION_EVENT_TYPE,
				source: '/nrj8n/workflow-runner/durable-journal',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					checkpointSeq: input.checkpointSeq,
					executionState: input.executionState ?? 'resumed',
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
			featureId: 'R03-F41',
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
				featureId: 'R03-F41',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
