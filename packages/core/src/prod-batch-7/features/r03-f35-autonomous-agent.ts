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
import type { PostgresBatch7FeatureRepository } from '../db/batch7-postgres-repository';

export const AUTONOMOUS_AGENT_EVENT_TYPE =
	'com.kestrel.r03.self_optimizing_autonomous_domain_agent_v2.v1';

export class AutonomousAgentError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AutonomousAgentError';
	}
}

export const PlanStepSchema = z.object({
	id: z.string().min(1).max(64),
	toolName: z.string().min(1).max(64),
	dependsOn: z.array(z.string().min(1).max(64)).max(20).default([]),
});

export const CreateAutonomousAgentRunSchema = z.object({
	goal: z.string().min(3).max(512),
	maxSteps: z.number().int().min(1).max(25).default(10),
	maxBudgetUsd: z.number().gt(0).max(50).default(5),
	planSteps: z.array(PlanStepSchema).min(1).max(25),
	simulatedSpinUpMs: z.number().min(0).max(10000).default(420),
});

export const UpdateAutonomousAgentRunSchema = z.object({
	version: z.number().int().min(1),
	runState: z.enum(['planned', 'running', 'completed', 'halted']).optional(),
	completedStepCount: z.number().int().min(0).max(25).optional(),
	spentBudgetUsd: z.number().min(0).max(50).optional(),
});

export type CreateAutonomousAgentRunInput = z.infer<typeof CreateAutonomousAgentRunSchema>;
export type UpdateAutonomousAgentRunInput = z.infer<typeof UpdateAutonomousAgentRunSchema>;

export interface AutonomousAgentRunPayload {
	goal: string;
	maxSteps: number;
	maxBudgetUsd: number;
	planSteps: ReadonlyArray<z.infer<typeof PlanStepSchema>>;
	topologicalOrder: readonly string[];
	planManifestSha256: string;
	runState: 'planned' | 'running' | 'completed' | 'halted';
	executionMode: 'bounded-react-dag' | 'safe-single-step-fallback';
	completedStepCount: number;
	spentBudgetUsd: number;
	spinUpMs: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export function validatePlanDagKahn(
	steps: ReadonlyArray<{ id: string; dependsOn: readonly string[] }>,
): { topologicalOrder: string[]; isAcyclic: boolean } {
	const stepIds = new Set(steps.map((step) => step.id));
	const inDegree = new Map<string, number>();
	const adjacency = new Map<string, string[]>();

	for (const step of steps) {
		inDegree.set(step.id, 0);
		adjacency.set(step.id, []);
	}

	for (const step of steps) {
		const uniqueDeps = new Set(step.dependsOn);
		for (const dep of uniqueDeps) {
			if (!stepIds.has(dep)) {
				throw new AutonomousAgentError(
					400,
					'UNKNOWN_STEP_DEPENDENCY',
					`Plan step '${step.id}' references unknown dependency '${dep}'.`,
				);
			}
			adjacency.get(dep)?.push(step.id);
			inDegree.set(step.id, (inDegree.get(step.id) ?? 0) + 1);
		}
	}

	const queue: string[] = [];
	for (const [id, degree] of inDegree.entries()) {
		if (degree === 0) {
			queue.push(id);
		}
	}

	const topologicalOrder: string[] = [];
	while (queue.length > 0) {
		const current = queue.shift();
		if (current === undefined) {
			break;
		}
		topologicalOrder.push(current);
		const neighbors = adjacency.get(current) ?? [];
		for (const neighbor of neighbors) {
			const nextDegree = (inDegree.get(neighbor) ?? 0) - 1;
			inDegree.set(neighbor, nextDegree);
			if (nextDegree === 0) {
				queue.push(neighbor);
			}
		}
	}

	return {
		topologicalOrder,
		isAcyclic: topologicalOrder.length === stepIds.size,
	};
}

export function formatAgentSseFrame(eventName: string, data: Record<string, unknown>): string {
	return `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
}

export class AutonomousAgentService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch7FeatureRepository<AutonomousAgentRunPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly spinUpSandboxFn?: (params: {
			goal: string;
			maxSteps: number;
		}) => Promise<{ spinUpMs: number }>,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateAutonomousAgentRunInput,
	): Promise<{
		record: FeatureStateRow<AutonomousAgentRunPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateAutonomousAgentRunSchema.parse(rawInput);

		if (input.planSteps.length > input.maxSteps) {
			throw new AutonomousAgentError(
				400,
				'PLAN_EXCEEDS_MAX_STEPS',
				`Plan contains ${input.planSteps.length} steps, exceeding maxSteps limit of ${input.maxSteps}.`,
			);
		}

		const { topologicalOrder, isAcyclic } = validatePlanDagKahn(input.planSteps);
		if (!isAcyclic) {
			throw new AutonomousAgentError(
				400,
				'CYCLIC_AGENT_PLAN',
				'Agent execution plan contains a dependency cycle and cannot be scheduled.',
			);
		}

		const planManifestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			goal: input.goal,
			maxSteps: input.maxSteps,
			maxBudgetUsd: input.maxBudgetUsd,
			topologicalOrder,
			planSteps: input.planSteps,
		});

		const { result: spinUpOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			spinUpMs: number;
			executionMode: 'bounded-react-dag' | 'safe-single-step-fallback';
		}>(
			async () => {
				if (this.spinUpSandboxFn) {
					const res = await this.spinUpSandboxFn({
						goal: input.goal,
						maxSteps: input.maxSteps,
					});
					return { spinUpMs: res.spinUpMs, executionMode: 'bounded-react-dag' };
				}
				return {
					spinUpMs: input.simulatedSpinUpMs,
					executionMode: 'bounded-react-dag',
				};
			},
			() => ({
				spinUpMs: 0,
				executionMode: 'safe-single-step-fallback',
			}),
		);

		const slaTargetMet = spinUpOutcome.spinUpMs < 1500;
		const cloudEvent = buildCloudEventEnvelope({
			type: AUTONOMOUS_AGENT_EVENT_TYPE,
			source: '/nrj8n/agents/autonomous-v2',
			subject: planManifestSha256.slice(0, 16),
			tenantId: principal.tenantId,
			data: {
				goal: input.goal,
				planManifestSha256,
				stepCount: input.planSteps.length,
				executionMode: spinUpOutcome.executionMode,
				spinUpMs: spinUpOutcome.spinUpMs,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: AutonomousAgentRunPayload = {
			goal: input.goal,
			maxSteps: input.maxSteps,
			maxBudgetUsd: input.maxBudgetUsd,
			planSteps: input.planSteps,
			topologicalOrder,
			planManifestSha256,
			runState: 'planned',
			executionMode: spinUpOutcome.executionMode,
			completedStepCount: 0,
			spentBudgetUsd: 0,
			spinUpMs: spinUpOutcome.spinUpMs,
			slaTargetMet,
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
				featureId: 'R03-F35',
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
	): Promise<ReadonlyArray<FeatureStateRow<AutonomousAgentRunPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<AutonomousAgentRunPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateAutonomousAgentRunInput,
	): Promise<{ record: FeatureStateRow<AutonomousAgentRunPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateAutonomousAgentRunSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextRunState = input.runState ?? existing.payload.runState;
		const nextCompletedStepCount = input.completedStepCount ?? existing.payload.completedStepCount;
		const nextSpentBudgetUsd = input.spentBudgetUsd ?? existing.payload.spentBudgetUsd;
		const nextPayload: AutonomousAgentRunPayload = {
			...existing.payload,
			runState: nextRunState,
			completedStepCount: nextCompletedStepCount,
			spentBudgetUsd: nextSpentBudgetUsd,
			cloudEvent: buildCloudEventEnvelope({
				type: AUTONOMOUS_AGENT_EVENT_TYPE,
				source: '/nrj8n/agents/autonomous-v2',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					runState: nextRunState,
					completedStepCount: nextCompletedStepCount,
					spentBudgetUsd: nextSpentBudgetUsd,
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
			featureId: 'R03-F35',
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
				featureId: 'R03-F35',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
