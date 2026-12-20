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
import type { PostgresBatch15FeatureRepository } from '../db/batch15-postgres-repository';

export const WORKFLOW_RUNBOOK_EVENT_TYPE =
	'com.kestrel.r03.automated_workflow_documentation_runbook_generator.v1';

export class WorkflowRunbookError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'WorkflowRunbookError';
	}
}

export const CreateWorkflowRunbookSchema = z.object({
	workflowId: z.string().min(3).max(128),
	workflowTitle: z.string().min(3).max(160),
	nodes: z
		.array(
			z.object({
				id: z.string().min(1).max(64),
				label: z.string().min(1).max(128),
				type: z.string().min(1).max(64),
			}),
		)
		.min(1)
		.max(100),
	edges: z
		.array(
			z.object({
				from: z.string().min(1).max(64),
				to: z.string().min(1).max(64),
			}),
		)
		.default([]),
	credentialScopes: z.array(z.string().min(1).max(64)).default([]),
	slaTargetMs: z.number().int().min(100).max(3_600_000).default(5000),
	escalationChannel: z.string().min(2).max(128).default('#ops-alerts'),
	gitCommitSha: z.string().min(4).max(64).default('HEAD'),
});

export const UpdateWorkflowRunbookSchema = z.object({
	version: z.number().int().min(1),
	gitCommitSha: z.string().min(4).max(64),
	escalationChannel: z.string().min(2).max(128).optional(),
	runbookStatus: z.enum(['synced', 'stale', 'archived']),
});

export type CreateWorkflowRunbookInput = z.infer<typeof CreateWorkflowRunbookSchema>;
export type UpdateWorkflowRunbookInput = z.infer<typeof UpdateWorkflowRunbookSchema>;

export interface WorkflowRunbookPayload {
	workflowId: string;
	workflowTitle: string;
	nodeCount: number;
	edgeCount: number;
	credentialScopes: string[];
	slaTargetMs: number;
	escalationChannel: string;
	gitCommitSha: string;
	mermaidDiagram: string;
	markdownRunbook: string;
	runbookDigestSha256: string;
	runbookStatus: 'synced' | 'stale' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function validateDagAndTopoSort(
	nodes: readonly { id: string }[],
	edges: readonly { from: string; to: string }[],
): string[] {
	const nodeSet = new Set(nodes.map((n) => n.id));
	const adjacency = new Map<string, string[]>();
	const inDegree = new Map<string, number>();

	for (const node of nodes) {
		adjacency.set(node.id, []);
		inDegree.set(node.id, 0);
	}

	for (const edge of edges) {
		if (!nodeSet.has(edge.from) || !nodeSet.has(edge.to)) {
			throw new WorkflowRunbookError(
				400,
				'RUNBOOK_INVALID_EDGE',
				`Edge ${edge.from} -> ${edge.to} references an unknown node.`,
			);
		}
		adjacency.get(edge.from)?.push(edge.to);
		inDegree.set(edge.to, (inDegree.get(edge.to) ?? 0) + 1);
	}

	const queue: string[] = [];
	for (const [id, deg] of inDegree.entries()) {
		if (deg === 0) queue.push(id);
	}

	const order: string[] = [];
	while (queue.length > 0) {
		const current = queue.shift();
		if (current === undefined) break;
		order.push(current);
		for (const next of adjacency.get(current) ?? []) {
			const nextDeg = (inDegree.get(next) ?? 1) - 1;
			inDegree.set(next, nextDeg);
			if (nextDeg === 0) queue.push(next);
		}
	}

	if (order.length !== nodes.length) {
		throw new WorkflowRunbookError(
			400,
			'RUNBOOK_DAG_CYCLE_DETECTED',
			'Workflow DAG contains a cycle and cannot compile into a runbook.',
		);
	}
	return order;
}

export class WorkflowRunbookService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch15FeatureRepository<WorkflowRunbookPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateWorkflowRunbookInput,
	): Promise<{
		record: FeatureStateRow<WorkflowRunbookPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateWorkflowRunbookSchema.parse(rawInput);

		validateDagAndTopoSort(input.nodes, input.edges);

		const mermaidLines = [
			'flowchart TD',
			...input.nodes.map((n) => `  ${n.id}["${n.label} (${n.type})"]`),
			...input.edges.map((e) => `  ${e.from} --> ${e.to}`),
		];
		const mermaidDiagram = mermaidLines.join('\n');

		const markdownRunbook = [
			`# ${input.workflowTitle}`,
			`- Workflow ID: \`${input.workflowId}\``,
			`- Git Commit: \`${input.gitCommitSha}\``,
			`- SLA Target: ${input.slaTargetMs}ms`,
			`- Escalation Channel: ${input.escalationChannel}`,
			`- Credential Scopes: ${input.credentialScopes.join(', ') || 'none'}`,
			'',
			'```mermaid',
			mermaidDiagram,
			'```',
		].join('\n');

		const runbookDigestSha256 = sha256Canonical({
			markdownRunbook,
			mermaidDiagram,
			gitCommitSha: input.gitCommitSha,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: WORKFLOW_RUNBOOK_EVENT_TYPE,
			source: 'urn:nrj8n:batch15:r03-f73',
			subject: input.workflowId,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				nodeCount: input.nodes.length,
				edgeCount: input.edges.length,
				runbookDigestSha256,
			},
		});

		const payload: WorkflowRunbookPayload = {
			workflowId: input.workflowId,
			workflowTitle: input.workflowTitle,
			nodeCount: input.nodes.length,
			edgeCount: input.edges.length,
			credentialScopes: input.credentialScopes,
			slaTargetMs: input.slaTargetMs,
			escalationChannel: input.escalationChannel,
			gitCommitSha: input.gitCommitSha,
			mermaidDiagram,
			markdownRunbook,
			runbookDigestSha256,
			runbookStatus: 'synced',
			degradedFallbackUsed: this.circuitBreaker.getState() === 'OPEN',
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F73',
			entityId: row.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs,
		});

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		principal: { tenantId: string },
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<WorkflowRunbookPayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<WorkflowRunbookPayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateWorkflowRunbookInput,
	): Promise<{
		record: FeatureStateRow<WorkflowRunbookPayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateWorkflowRunbookSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		const cloudEvent = buildCloudEventEnvelope({
			type: WORKFLOW_RUNBOOK_EVENT_TYPE,
			source: 'urn:nrj8n:batch15:r03-f73',
			subject: current.workflowId,
			tenantId: principal.tenantId,
			data: {
				workflowId: current.workflowId,
				gitCommitSha: input.gitCommitSha,
				runbookStatus: input.runbookStatus,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				gitCommitSha: input.gitCommitSha,
				escalationChannel: input.escalationChannel ?? current.escalationChannel,
				runbookStatus: input.runbookStatus,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F73',
				entityId: id,
				action: 'update',
				latencyMs,
			});
		}

		return { record: updated, latencyMs };
	}

	async delete(principal: { tenantId: string; actorId: string }, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F73',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
