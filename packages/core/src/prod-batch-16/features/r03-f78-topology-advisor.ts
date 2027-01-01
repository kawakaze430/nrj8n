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

export const TOPOLOGY_ADVISOR_EVENT_TYPE =
	'com.kestrel.r03.autonomous_self_optimizing_workflow_topology_advisor.v1';

export class TopologyAdvisorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'TopologyAdvisorError';
	}
}

export const CreateTopologyAdvisorSchema = z.object({
	workflowId: z.string().min(3).max(128),
	baselineMonthlyCostCents: z.number().int().min(100),
	baselineP95LatencyMs: z.number().int().min(10),
	nodes: z.array(z.string().min(1).max(64)).min(1).max(100),
	edges: z
		.array(
			z.object({
				from: z.string().min(1).max(64),
				to: z.string().min(1).max(64),
			}),
		)
		.default([]),
	optimizations: z
		.array(
			z.enum(['parallelize_branches', 'batch_requests', 'prefix_cache', 'llm_to_slm_downgrade']),
		)
		.min(1),
	shadowReplayVerified: z.boolean().default(true),
});

export const UpdateTopologyAdvisorSchema = z.object({
	version: z.number().int().min(1),
	proposalStatus: z.enum(['proposed', 'shadow_tested', 'approved', 'rejected', 'merged']),
});

export type CreateTopologyAdvisorInput = z.infer<typeof CreateTopologyAdvisorSchema>;
export type UpdateTopologyAdvisorInput = z.infer<typeof UpdateTopologyAdvisorSchema>;

export interface TopologyAdvisorPayload {
	workflowId: string;
	baselineMonthlyCostCents: number;
	projectedMonthlyCostCents: number;
	monthlySavingsCents: number;
	costReductionPct: number;
	baselineP95LatencyMs: number;
	projectedP95LatencyMs: number;
	latencyReductionPct: number;
	optimizations: string[];
	topologicalOrder: string[];
	shadowReplayVerified: boolean;
	proposalDigestSha256: string;
	proposalStatus: 'proposed' | 'shadow_tested' | 'approved' | 'rejected' | 'merged';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function kahnTopologicalSort(
	nodes: string[],
	edges: Array<{ from: string; to: string }>,
): string[] {
	const nodeSet = new Set(nodes);
	const inDegree = new Map<string, number>();
	const adj = new Map<string, string[]>();
	for (const n of nodes) {
		inDegree.set(n, 0);
		adj.set(n, []);
	}
	for (const edge of edges) {
		if (!nodeSet.has(edge.from) || !nodeSet.has(edge.to)) {
			throw new TopologyAdvisorError(
				400,
				'TOPOLOGY_UNKNOWN_NODE',
				`Edge ${edge.from} -> ${edge.to} references unknown node.`,
			);
		}
		adj.get(edge.from)?.push(edge.to);
		inDegree.set(edge.to, (inDegree.get(edge.to) ?? 0) + 1);
	}
	const queue: string[] = [];
	for (const [n, deg] of inDegree.entries()) {
		if (deg === 0) queue.push(n);
	}
	const order: string[] = [];
	while (queue.length > 0) {
		const cur = queue.shift();
		if (!cur) break;
		order.push(cur);
		for (const next of adj.get(cur) ?? []) {
			const nextDeg = (inDegree.get(next) ?? 1) - 1;
			inDegree.set(next, nextDeg);
			if (nextDeg === 0) queue.push(next);
		}
	}
	if (order.length !== nodes.length) {
		throw new TopologyAdvisorError(
			400,
			'TOPOLOGY_CYCLE_DETECTED',
			'Workflow topology contains a cycle and cannot be optimized as a DAG.',
		);
	}
	return order;
}

export class TopologyAdvisorService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch16FeatureRepository<TopologyAdvisorPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateTopologyAdvisorInput,
	): Promise<{
		record: FeatureStateRow<TopologyAdvisorPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateTopologyAdvisorSchema.parse(rawInput);

		if (!input.shadowReplayVerified) {
			throw new TopologyAdvisorError(
				403,
				'SHADOW_REPLAY_REQUIRED',
				'Autonomous topology changes must pass F46 shadow replay before PR proposal.',
			);
		}

		const topoOrder = kahnTopologicalSort(input.nodes, input.edges);
		const costReductionPct = Math.min(75, 15 + input.optimizations.length * 12);
		const latencyReductionPct = Math.min(70, 12 + input.optimizations.length * 10);
		const projectedMonthlyCostCents = Math.round(
			(input.baselineMonthlyCostCents * (100 - costReductionPct)) / 100,
		);
		const monthlySavingsCents = input.baselineMonthlyCostCents - projectedMonthlyCostCents;
		const projectedP95LatencyMs = Math.round(
			(input.baselineP95LatencyMs * (100 - latencyReductionPct)) / 100,
		);

		const degraded = this.circuitBreaker.getState() === 'OPEN';
		const digest = sha256Canonical({
			tenantId: principal.tenantId,
			workflowId: input.workflowId,
			topoOrder,
			optimizations: input.optimizations,
		});

		const payload: TopologyAdvisorPayload = {
			workflowId: input.workflowId,
			baselineMonthlyCostCents: input.baselineMonthlyCostCents,
			projectedMonthlyCostCents,
			monthlySavingsCents,
			costReductionPct,
			baselineP95LatencyMs: input.baselineP95LatencyMs,
			projectedP95LatencyMs,
			latencyReductionPct,
			optimizations: input.optimizations,
			topologicalOrder: topoOrder,
			shadowReplayVerified: true,
			proposalDigestSha256: digest,
			proposalStatus: degraded ? 'proposed' : 'shadow_tested',
			degradedFallbackUsed: degraded,
			cloudEvent: buildCloudEventEnvelope({
				type: TOPOLOGY_ADVISOR_EVENT_TYPE,
				source: `/nrj8n/tenants/${principal.tenantId}/topology-advisor`,
				subject: input.workflowId,
				tenantId: principal.tenantId,
				data: {
					workflowId: input.workflowId,
					costReductionPct,
					latencyReductionPct,
					monthlySavingsCents,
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
				featureId: 'R03-F78',
				entityId: row.id,
				action: 'topology_optimization_propose',
				latencyMs: Math.max(1, Date.now() - startedAt),
			});
		}

		return { record: row, deduplicated, latencyMs: Math.max(1, Date.now() - startedAt) };
	}

	async list(
		tenantId: string,
		limit = 50,
	): Promise<Array<FeatureStateRow<TopologyAdvisorPayload>>> {
		return await this.repo.listByTenant(tenantId, limit);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<TopologyAdvisorPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateTopologyAdvisorInput,
	): Promise<FeatureStateRow<TopologyAdvisorPayload>> {
		const input = UpdateTopologyAdvisorSchema.parse(rawInput);
		const current = await this.repo.findById(principal.tenantId, id);
		if (!current) {
			throw new TopologyAdvisorError(404, 'PROPOSAL_NOT_FOUND', `Proposal ${id} not found`);
		}
		return await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current.payload,
				proposalStatus: input.proposalStatus,
			},
		});
	}

	async remove(tenantId: string, id: string): Promise<boolean> {
		return await this.repo.deleteById(tenantId, id);
	}
}
