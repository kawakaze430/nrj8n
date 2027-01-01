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
import type { PostgresBatch12FeatureRepository } from '../db/batch12-postgres-repository';

export const NL_DAG_SYNTH_EVENT_TYPE =
	'com.kestrel.r03.natural_language_to_verified_dag_synthesizer.v1';

const UNSAFE_EXPRESSION_PATTERN = /\b(?:eval|Function|process\.exit|child_process)\b/i;

export class NlDagSynthesizerError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'NlDagSynthesizerError';
	}
}

export const CandidateNodeSchema = z.object({
	id: z.string().min(1).max(64),
	type: z.string().min(1).max(64),
	expression: z.string().max(500).optional(),
	requiredCredential: z.string().min(2).max(64).optional(),
});

export const CandidateEdgeSchema = z.object({
	from: z.string().min(1).max(64),
	to: z.string().min(1).max(64),
});

export const CreateNlDagSynthSchema = z.object({
	prompt: z.string().min(10).max(4000),
	samplePayloadJson: z.string().min(2).max(16384).default('{}'),
	candidateNodes: z.array(CandidateNodeSchema).min(1).max(64),
	candidateEdges: z.array(CandidateEdgeSchema).default([]),
	connectedCredentials: z.array(z.string().min(2).max(64)).default([]),
	daytonaSandboxPassed: z.boolean().default(true),
});

export const UpdateNlDagSynthSchema = z.object({
	version: z.number().int().min(1),
	connectedCredentials: z.array(z.string().min(2).max(64)).optional(),
	daytonaSandboxPassed: z.boolean().optional(),
	activationStatus: z.enum(['draft', 'verified', 'active', 'archived']),
});

export type CreateNlDagSynthInput = z.infer<typeof CreateNlDagSynthSchema>;
export type UpdateNlDagSynthInput = z.infer<typeof UpdateNlDagSynthSchema>;

type CandidateNode = z.infer<typeof CandidateNodeSchema>;
type CandidateEdge = z.infer<typeof CandidateEdgeSchema>;

export interface NlDagSynthPayload {
	prompt: string;
	samplePayloadJson: string;
	candidateNodes: ReadonlyArray<CandidateNode>;
	candidateEdges: ReadonlyArray<CandidateEdge>;
	topologicalOrder: readonly string[];
	connectedCredentials: readonly string[];
	missingCredentials: readonly string[];
	daytonaSandboxPassed: boolean;
	activationStatus: 'draft' | 'verified' | 'active' | 'archived';
	dagDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function validateSamplePayloadJson(rawJson: string): void {
	try {
		JSON.parse(rawJson);
	} catch {
		throw new NlDagSynthesizerError(
			400,
			'INVALID_SAMPLE_PAYLOAD_JSON',
			'samplePayloadJson must be valid JSON.',
		);
	}
}

function validateNodeExpressions(nodes: ReadonlyArray<CandidateNode>): void {
	for (const node of nodes) {
		if (node.expression !== undefined && UNSAFE_EXPRESSION_PATTERN.test(node.expression)) {
			throw new NlDagSynthesizerError(
				400,
				'UNSAFE_NODE_EXPRESSION',
				`Node "${node.id}" expression contains a disallowed JavaScript pattern.`,
			);
		}
	}
}

function validateDagAndSort(
	nodes: ReadonlyArray<CandidateNode>,
	edges: ReadonlyArray<CandidateEdge>,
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
			throw new NlDagSynthesizerError(
				400,
				'SYNTH_INVALID_EDGE',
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
		throw new NlDagSynthesizerError(
			400,
			'SYNTH_DAG_CYCLE_DETECTED',
			'Synthesized graph contains a cycle and is not a valid DAG.',
		);
	}

	return topologicalOrder;
}

function computeMissingCredentials(
	nodes: ReadonlyArray<CandidateNode>,
	connectedCredentials: readonly string[],
): string[] {
	const connectedSet = new Set<string>(connectedCredentials);
	const missingSet = new Set<string>();
	for (const node of nodes) {
		if (node.requiredCredential && !connectedSet.has(node.requiredCredential)) {
			missingSet.add(node.requiredCredential);
		}
	}
	return Array.from(missingSet).sort((a, b) => a.localeCompare(b));
}

export class NlDagSynthesizerService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch12FeatureRepository<NlDagSynthPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateNlDagSynthInput,
	): Promise<{
		record: FeatureStateRow<NlDagSynthPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateNlDagSynthSchema.parse(rawInput);

		validateSamplePayloadJson(input.samplePayloadJson);
		validateNodeExpressions(input.candidateNodes);
		const topologicalOrder = validateDagAndSort(input.candidateNodes, input.candidateEdges);

		const sortedNodes = [...input.candidateNodes].sort((a, b) => a.id.localeCompare(b.id));
		const sortedEdges = [...input.candidateEdges].sort(
			(a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to),
		);
		const connectedCredentials = Array.from(new Set(input.connectedCredentials)).sort((a, b) =>
			a.localeCompare(b),
		);
		const missingCredentials = computeMissingCredentials(sortedNodes, connectedCredentials);

		const buildArtifact = () => {
			const dagDigestSha256 = sha256Canonical({
				prompt: input.prompt,
				nodes: sortedNodes,
				edges: sortedEdges,
				topologicalOrder,
			});
			return { dagDigestSha256 };
		};

		const { result: artifact, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => buildArtifact(),
			() => buildArtifact(),
		);

		const activationStatus: 'draft' | 'verified' =
			input.daytonaSandboxPassed && missingCredentials.length === 0 ? 'verified' : 'draft';

		const cloudEvent = buildCloudEventEnvelope({
			type: NL_DAG_SYNTH_EVENT_TYPE,
			source: '/nrj8n/synthesizer/nl-dag',
			subject: artifact.dagDigestSha256,
			tenantId: principal.tenantId,
			data: {
				dagDigestSha256: artifact.dagDigestSha256,
				nodeCount: sortedNodes.length,
				edgeCount: sortedEdges.length,
				missingCredentials,
				daytonaSandboxPassed: input.daytonaSandboxPassed,
				activationStatus,
				degradedFallbackUsed,
			},
		});

		const payload: NlDagSynthPayload = {
			prompt: input.prompt,
			samplePayloadJson: input.samplePayloadJson,
			candidateNodes: sortedNodes,
			candidateEdges: sortedEdges,
			topologicalOrder,
			connectedCredentials,
			missingCredentials,
			daytonaSandboxPassed: input.daytonaSandboxPassed,
			activationStatus,
			dagDigestSha256: artifact.dagDigestSha256,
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
				featureId: 'R03-F59',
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
	): Promise<ReadonlyArray<FeatureStateRow<NlDagSynthPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<NlDagSynthPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateNlDagSynthInput,
	): Promise<{ record: FeatureStateRow<NlDagSynthPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateNlDagSynthSchema.parse(rawInput);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const effectiveConnectedCredentials =
			input.connectedCredentials !== undefined
				? Array.from(new Set(input.connectedCredentials)).sort((a, b) => a.localeCompare(b))
				: existing.payload.connectedCredentials;
		const effectiveDaytonaPassed =
			input.daytonaSandboxPassed ?? existing.payload.daytonaSandboxPassed;
		const remainingMissingCredentials = computeMissingCredentials(
			existing.payload.candidateNodes,
			effectiveConnectedCredentials,
		);

		if (
			input.activationStatus === 'active' &&
			(!effectiveDaytonaPassed || remainingMissingCredentials.length > 0)
		) {
			throw new NlDagSynthesizerError(
				409,
				'SYNTH_ACTIVATION_GATE_BLOCKED',
				`Cannot activate synthesized DAG: daytonaSandboxPassed=${String(effectiveDaytonaPassed)}, missingCredentials=[${remainingMissingCredentials.join(', ')}].`,
			);
		}

		const dagDigestSha256 = sha256Canonical({
			prompt: existing.payload.prompt,
			nodes: existing.payload.candidateNodes,
			edges: existing.payload.candidateEdges,
			topologicalOrder: existing.payload.topologicalOrder,
		});

		const nextPayload: NlDagSynthPayload = {
			...existing.payload,
			connectedCredentials: effectiveConnectedCredentials,
			missingCredentials: remainingMissingCredentials,
			daytonaSandboxPassed: effectiveDaytonaPassed,
			activationStatus: input.activationStatus,
			dagDigestSha256,
			cloudEvent: buildCloudEventEnvelope({
				type: NL_DAG_SYNTH_EVENT_TYPE,
				source: '/nrj8n/synthesizer/nl-dag',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					dagDigestSha256,
					activationStatus: input.activationStatus,
					daytonaSandboxPassed: effectiveDaytonaPassed,
					missingCredentials: remainingMissingCredentials,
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
			featureId: 'R03-F59',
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
				featureId: 'R03-F59',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
