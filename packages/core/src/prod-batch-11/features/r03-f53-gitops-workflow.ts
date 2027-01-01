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
import type { PostgresBatch11FeatureRepository } from '../db/batch11-postgres-repository';

export const GITOPS_WORKFLOW_EVENT_TYPE =
	'com.kestrel.r03.gitops_workflow_as_code_branch_previews_pr_diff.v1';

export class GitOpsWorkflowError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'GitOpsWorkflowError';
	}
}

export const GitOpsNodeSchema = z.object({
	id: z.string().min(1).max(64),
	type: z.string().min(1).max(64),
	label: z.string().min(1).max(120),
});

export const GitOpsEdgeSchema = z.object({
	from: z.string().min(1).max(64),
	to: z.string().min(1).max(64),
});

export const CreateGitOpsWorkflowSchema = z.object({
	workflowId: z.string().min(3).max(128),
	repository: z.string().min(3).max(200),
	baseBranch: z.string().min(1).max(100).default('main'),
	previewBranch: z.string().min(1).max(100),
	format: z.enum(['yaml', 'typescript']).default('yaml'),
	nodes: z.array(GitOpsNodeSchema).min(1).max(100),
	edges: z.array(GitOpsEdgeSchema).default([]),
	baselineNodes: z.array(GitOpsNodeSchema).default([]),
	requiredApprovals: z.number().int().min(1).max(10).default(1),
	reviewApprovals: z.number().int().min(0).max(10).default(0),
});

export const UpdateGitOpsWorkflowSchema = z.object({
	version: z.number().int().min(1),
	reviewApprovals: z.number().int().min(0).max(10).optional(),
	promotionStatus: z.enum(['preview', 'approved', 'promoted', 'closed']),
});

export type CreateGitOpsWorkflowInput = z.infer<typeof CreateGitOpsWorkflowSchema>;
export type UpdateGitOpsWorkflowInput = z.infer<typeof UpdateGitOpsWorkflowSchema>;

type GitOpsNode = z.infer<typeof GitOpsNodeSchema>;
type GitOpsEdge = z.infer<typeof GitOpsEdgeSchema>;

export interface GitOpsWorkflowPayload {
	workflowId: string;
	repository: string;
	baseBranch: string;
	previewBranch: string;
	format: 'yaml' | 'typescript';
	nodes: ReadonlyArray<GitOpsNode>;
	edges: ReadonlyArray<GitOpsEdge>;
	topologicalOrder: readonly string[];
	canonicalYaml: string;
	canonicalYamlSha256: string;
	roundTripLossless: boolean;
	addedNodeIds: readonly string[];
	removedNodeIds: readonly string[];
	modifiedNodeIds: readonly string[];
	diffSummary: string;
	requiredApprovals: number;
	reviewApprovals: number;
	promotionStatus: 'preview' | 'approved' | 'promoted' | 'closed';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function validateDagAndSort(
	nodes: ReadonlyArray<GitOpsNode>,
	edges: ReadonlyArray<GitOpsEdge>,
): string[] {
	const nodeIds = new Set<string>();
	for (const node of nodes) {
		nodeIds.add(node.id);
	}

	const indegree = new Map<string, number>();
	const adjacency = new Map<string, string[]>();
	for (const id of nodeIds) {
		indegree.set(id, 0);
		adjacency.set(id, []);
	}

	for (const edge of edges) {
		if (!nodeIds.has(edge.from) || !nodeIds.has(edge.to)) {
			throw new GitOpsWorkflowError(
				400,
				'GITOPS_INVALID_EDGE',
				`Edge ${edge.from} -> ${edge.to} references an unknown node.`,
			);
		}
		const neighbors = adjacency.get(edge.from);
		if (neighbors) {
			neighbors.push(edge.to);
		}
		indegree.set(edge.to, (indegree.get(edge.to) ?? 0) + 1);
	}

	for (const neighbors of adjacency.values()) {
		neighbors.sort((a, b) => a.localeCompare(b));
	}

	const queue: string[] = Array.from(nodeIds)
		.filter((id) => (indegree.get(id) ?? 0) === 0)
		.sort((a, b) => a.localeCompare(b));

	const topologicalOrder: string[] = [];
	while (queue.length > 0) {
		const current = queue.shift();
		if (current === undefined) {
			break;
		}
		topologicalOrder.push(current);

		const neighbors = adjacency.get(current) ?? [];
		for (const next of neighbors) {
			const nextDegree = (indegree.get(next) ?? 0) - 1;
			indegree.set(next, nextDegree);
			if (nextDegree === 0) {
				queue.push(next);
				queue.sort((a, b) => a.localeCompare(b));
			}
		}
	}

	if (topologicalOrder.length !== nodeIds.size) {
		throw new GitOpsWorkflowError(
			400,
			'GITOPS_DAG_CYCLE_DETECTED',
			'Workflow graph contains a cycle and is not a valid DAG.',
		);
	}

	return topologicalOrder;
}

function serializeCanonicalYaml(params: {
	workflowId: string;
	repository: string;
	baseBranch: string;
	previewBranch: string;
	format: 'yaml' | 'typescript';
	nodes: ReadonlyArray<GitOpsNode>;
	edges: ReadonlyArray<GitOpsEdge>;
}): { canonicalYaml: string; sortedNodes: GitOpsNode[]; sortedEdges: GitOpsEdge[] } {
	const sortedNodes = [...params.nodes].sort((a, b) => a.id.localeCompare(b.id));
	const sortedEdges = [...params.edges].sort(
		(a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to),
	);

	const lines: string[] = [
		`workflowId: ${JSON.stringify(params.workflowId)}`,
		`repository: ${JSON.stringify(params.repository)}`,
		`baseBranch: ${JSON.stringify(params.baseBranch)}`,
		`previewBranch: ${JSON.stringify(params.previewBranch)}`,
		`format: ${JSON.stringify(params.format)}`,
		'nodes:',
	];

	for (const node of sortedNodes) {
		lines.push(`  - id: ${JSON.stringify(node.id)}`);
		lines.push(`    type: ${JSON.stringify(node.type)}`);
		lines.push(`    label: ${JSON.stringify(node.label)}`);
	}

	if (sortedEdges.length === 0) {
		lines.push('edges: []');
	} else {
		lines.push('edges:');
		for (const edge of sortedEdges) {
			lines.push(`  - from: ${JSON.stringify(edge.from)}`);
			lines.push(`    to: ${JSON.stringify(edge.to)}`);
		}
	}

	return {
		canonicalYaml: lines.join('\n'),
		sortedNodes,
		sortedEdges,
	};
}

function parseYamlStringScalar(raw: string): string {
	const trimmed = raw.trim();
	if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
		return JSON.parse(trimmed) as string;
	}
	return trimmed;
}

function verifyYamlRoundTrip(
	canonicalYaml: string,
	expectedNodes: ReadonlyArray<GitOpsNode>,
	expectedEdges: ReadonlyArray<GitOpsEdge>,
): boolean {
	const parsedNodeIds: string[] = [];
	const parsedEdges: string[] = [];

	let section: 'none' | 'nodes' | 'edges' = 'none';
	let pendingEdgeFrom: string | null = null;

	for (const line of canonicalYaml.split('\n')) {
		if (line === 'nodes:') {
			section = 'nodes';
			continue;
		}
		if (line === 'edges:' || line === 'edges: []') {
			section = 'edges';
			continue;
		}

		if (section === 'nodes' && line.startsWith('  - id: ')) {
			parsedNodeIds.push(parseYamlStringScalar(line.slice('  - id: '.length)));
		} else if (section === 'edges') {
			if (line.startsWith('  - from: ')) {
				pendingEdgeFrom = parseYamlStringScalar(line.slice('  - from: '.length));
			} else if (line.startsWith('    to: ') && pendingEdgeFrom !== null) {
				const to = parseYamlStringScalar(line.slice('    to: '.length));
				parsedEdges.push(`${pendingEdgeFrom}->${to}`);
				pendingEdgeFrom = null;
			}
		}
	}

	if (parsedNodeIds.length !== expectedNodes.length) {
		return false;
	}
	if (parsedEdges.length !== expectedEdges.length) {
		return false;
	}

	for (let i = 0; i < expectedNodes.length; i += 1) {
		if (parsedNodeIds[i] !== expectedNodes[i].id) {
			return false;
		}
	}
	for (let i = 0; i < expectedEdges.length; i += 1) {
		const expectedKey = `${expectedEdges[i].from}->${expectedEdges[i].to}`;
		if (parsedEdges[i] !== expectedKey) {
			return false;
		}
	}

	return true;
}

function computeNodeGraphDiff(
	baselineNodes: ReadonlyArray<GitOpsNode>,
	currentNodes: ReadonlyArray<GitOpsNode>,
): {
	addedNodeIds: string[];
	removedNodeIds: string[];
	modifiedNodeIds: string[];
	diffSummary: string;
} {
	const baselineMap = new Map<string, GitOpsNode>();
	for (const node of baselineNodes) {
		baselineMap.set(node.id, node);
	}

	const currentMap = new Map<string, GitOpsNode>();
	for (const node of currentNodes) {
		currentMap.set(node.id, node);
	}

	const addedNodeIds: string[] = [];
	const removedNodeIds: string[] = [];
	const modifiedNodeIds: string[] = [];

	for (const [id, node] of currentMap.entries()) {
		const base = baselineMap.get(id);
		if (!base) {
			addedNodeIds.push(id);
		} else if (base.type !== node.type || base.label !== node.label) {
			modifiedNodeIds.push(id);
		}
	}

	for (const id of baselineMap.keys()) {
		if (!currentMap.has(id)) {
			removedNodeIds.push(id);
		}
	}

	addedNodeIds.sort((a, b) => a.localeCompare(b));
	removedNodeIds.sort((a, b) => a.localeCompare(b));
	modifiedNodeIds.sort((a, b) => a.localeCompare(b));

	const diffSummary = `+${addedNodeIds.length} added, -${removedNodeIds.length} removed, ~${modifiedNodeIds.length} modified`;

	return {
		addedNodeIds,
		removedNodeIds,
		modifiedNodeIds,
		diffSummary,
	};
}

export class GitOpsWorkflowService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch11FeatureRepository<GitOpsWorkflowPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateGitOpsWorkflowInput,
	): Promise<{
		record: FeatureStateRow<GitOpsWorkflowPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateGitOpsWorkflowSchema.parse(rawInput);

		const topologicalOrder = validateDagAndSort(input.nodes, input.edges);

		const buildArtifact = () => {
			const { canonicalYaml, sortedNodes, sortedEdges } = serializeCanonicalYaml({
				workflowId: input.workflowId,
				repository: input.repository,
				baseBranch: input.baseBranch,
				previewBranch: input.previewBranch,
				format: input.format,
				nodes: input.nodes,
				edges: input.edges,
			});
			const roundTripLossless = verifyYamlRoundTrip(canonicalYaml, sortedNodes, sortedEdges);
			const diff = computeNodeGraphDiff(input.baselineNodes, sortedNodes);
			const canonicalYamlSha256 = sha256Canonical({ canonicalYaml, topologicalOrder });
			return {
				canonicalYaml,
				sortedNodes,
				sortedEdges,
				roundTripLossless,
				diff,
				canonicalYamlSha256,
			};
		};

		const { result: artifact, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => buildArtifact(),
			() => buildArtifact(),
		);

		const cloudEvent = buildCloudEventEnvelope({
			type: GITOPS_WORKFLOW_EVENT_TYPE,
			source: '/nrj8n/gitops/workflow-as-code',
			subject: input.workflowId,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				repository: input.repository,
				baseBranch: input.baseBranch,
				previewBranch: input.previewBranch,
				canonicalYamlSha256: artifact.canonicalYamlSha256,
				roundTripLossless: artifact.roundTripLossless,
				diffSummary: artifact.diff.diffSummary,
				degradedFallbackUsed,
			},
		});

		const payload: GitOpsWorkflowPayload = {
			workflowId: input.workflowId,
			repository: input.repository,
			baseBranch: input.baseBranch,
			previewBranch: input.previewBranch,
			format: input.format,
			nodes: artifact.sortedNodes,
			edges: artifact.sortedEdges,
			topologicalOrder,
			canonicalYaml: artifact.canonicalYaml,
			canonicalYamlSha256: artifact.canonicalYamlSha256,
			roundTripLossless: artifact.roundTripLossless,
			addedNodeIds: artifact.diff.addedNodeIds,
			removedNodeIds: artifact.diff.removedNodeIds,
			modifiedNodeIds: artifact.diff.modifiedNodeIds,
			diffSummary: artifact.diff.diffSummary,
			requiredApprovals: input.requiredApprovals,
			reviewApprovals: input.reviewApprovals,
			promotionStatus: 'preview',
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
				featureId: 'R03-F53',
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
	): Promise<ReadonlyArray<FeatureStateRow<GitOpsWorkflowPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<GitOpsWorkflowPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateGitOpsWorkflowInput,
	): Promise<{ record: FeatureStateRow<GitOpsWorkflowPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateGitOpsWorkflowSchema.parse(rawInput);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextApprovals = input.reviewApprovals ?? existing.payload.reviewApprovals;
		if (
			input.promotionStatus === 'promoted' &&
			nextApprovals < existing.payload.requiredApprovals
		) {
			throw new GitOpsWorkflowError(
				409,
				'GITOPS_REVIEW_APPROVAL_REQUIRED',
				`Cannot promote workflow: reviewApprovals (${nextApprovals}) is below requiredApprovals (${existing.payload.requiredApprovals}).`,
			);
		}

		const nextPayload: GitOpsWorkflowPayload = {
			...existing.payload,
			reviewApprovals: nextApprovals,
			promotionStatus: input.promotionStatus,
			canonicalYamlSha256: sha256Canonical({
				canonicalYaml: existing.payload.canonicalYaml,
				topologicalOrder: existing.payload.topologicalOrder,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: GITOPS_WORKFLOW_EVENT_TYPE,
				source: '/nrj8n/gitops/workflow-as-code',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					workflowId: existing.payload.workflowId,
					promotionStatus: input.promotionStatus,
					reviewApprovals: nextApprovals,
					requiredApprovals: existing.payload.requiredApprovals,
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
			featureId: 'R03-F53',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async remove(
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
				featureId: 'R03-F53',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
