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
import type { PostgresBatch6FeatureRepository } from '../db/batch6-postgres-repository';

export const LIGHTRAG_GRAPH_EVENT_TYPE =
	'com.kestrel.r03.r42_lightrag_multi_hop_context_enrichment.v1';

export class LightRagGraphError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'LightRagGraphError';
	}
}

export const CreateLightRagGraphSchema = z.object({
	graphNamespace: z.string().min(2).max(128),
	seedEntityId: z.string().min(1).max(128),
	maxHops: z.number().int().min(1).max(3).default(2),
	entities: z
		.array(
			z.object({
				id: z.string().min(1).max(128),
				label: z.string().min(1).max(128),
				entityType: z.string().min(1).max(64),
			}),
		)
		.min(1)
		.max(200),
	edges: z
		.array(
			z.object({
				source: z.string().min(1).max(128),
				target: z.string().min(1).max(128),
				relation: z.string().min(1).max(64),
				weight: z.number().min(0).max(1).default(1),
			}),
		)
		.max(500),
	rejectCycles: z.boolean().default(false),
	simulatedQueryLatencyMs: z.number().min(0).max(5000).default(65),
});

export const UpdateLightRagGraphSchema = z.object({
	version: z.number().int().min(1),
	maxHops: z.number().int().min(1).max(3).optional(),
	appendEdges: z
		.array(
			z.object({
				source: z.string().min(1).max(128),
				target: z.string().min(1).max(128),
				relation: z.string().min(1).max(64),
				weight: z.number().min(0).max(1).default(1),
			}),
		)
		.max(100)
		.optional(),
});

export type CreateLightRagGraphInput = z.infer<typeof CreateLightRagGraphSchema>;
export type UpdateLightRagGraphInput = z.infer<typeof UpdateLightRagGraphSchema>;

export interface LightRagGraphPayload {
	graphNamespace: string;
	seedEntityId: string;
	maxHops: number;
	entities: Array<{ id: string; label: string; entityType: string }>;
	edges: Array<{ source: string; target: string; relation: string; weight: number }>;
	visitedEntityIds: string[];
	traversedEdgeCount: number;
	hasCycle: boolean;
	subgraphDigestSha256: string;
	queryMode: 'hybrid-multi-hop' | 'local-1hop-fallback';
	queryLatencyMs: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type RemoteGraphQueryFn = (params: {
	graphNamespace: string;
	seedEntityId: string;
	maxHops: number;
}) => Promise<{ queryLatencyMs: number }>;

export function traverseBoundedMultiHop(
	entities: ReadonlyArray<{ id: string; label: string; entityType: string }>,
	edges: ReadonlyArray<{ source: string; target: string; relation: string; weight: number }>,
	seedEntityId: string,
	maxHops: number,
): {
	visitedEntityIds: string[];
	traversedEdgeCount: number;
	hasCycle: boolean;
	subgraphDigestSha256: string;
} {
	const entityIds = new Set<string>(entities.map((entity) => entity.id));
	if (!entityIds.has(seedEntityId)) {
		throw new LightRagGraphError(
			400,
			'SEED_ENTITY_NOT_FOUND',
			`seedEntityId '${seedEntityId}' does not exist in the provided entities list.`,
		);
	}

	const outgoing = new Map<
		string,
		Array<{ source: string; target: string; relation: string; weight: number }>
	>();
	const inDegree = new Map<string, number>();

	for (const id of entityIds) {
		outgoing.set(id, []);
		inDegree.set(id, 0);
	}

	for (const edge of edges) {
		if (!entityIds.has(edge.source) || !entityIds.has(edge.target)) {
			continue;
		}
		outgoing.get(edge.source)?.push(edge);
		inDegree.set(edge.target, (inDegree.get(edge.target) ?? 0) + 1);
	}

	// Kahn's algorithm for cycle detection
	const kahnQueue: string[] = [];
	for (const [id, degree] of inDegree.entries()) {
		if (degree === 0) {
			kahnQueue.push(id);
		}
	}

	let processedCount = 0;
	let kahnHead = 0;
	while (kahnHead < kahnQueue.length) {
		const current = kahnQueue[kahnHead];
		kahnHead += 1;
		if (current === undefined) {
			continue;
		}
		processedCount += 1;
		const neighbors = outgoing.get(current) ?? [];
		for (const edge of neighbors) {
			const nextDegree = (inDegree.get(edge.target) ?? 0) - 1;
			inDegree.set(edge.target, nextDegree);
			if (nextDegree === 0) {
				kahnQueue.push(edge.target);
			}
		}
	}
	const hasCycle = processedCount < entityIds.size;

	// Cycle-safe BFS from seedEntityId up to maxHops
	const visited = new Set<string>([seedEntityId]);
	const visitedEntityIds: string[] = [seedEntityId];
	const traversedEdges: Array<{ source: string; target: string; relation: string; weight: number }> = [];
	const bfsQueue: Array<{ id: string; depth: number }> = [{ id: seedEntityId, depth: 0 }];
	let bfsHead = 0;

	while (bfsHead < bfsQueue.length) {
		const current = bfsQueue[bfsHead];
		bfsHead += 1;
		if (current === undefined || current.depth >= maxHops) {
			continue;
		}
		const neighbors = outgoing.get(current.id) ?? [];
		for (const edge of neighbors) {
			traversedEdges.push(edge);
			if (!visited.has(edge.target)) {
				visited.add(edge.target);
				visitedEntityIds.push(edge.target);
				bfsQueue.push({ id: edge.target, depth: current.depth + 1 });
			}
		}
	}

	const sortedVisited = [...visitedEntityIds].sort();
	const sortedEdges = [...traversedEdges].sort((a, b) => {
		const keyA = `${a.source}|${a.target}|${a.relation}`;
		const keyB = `${b.source}|${b.target}|${b.relation}`;
		return keyA.localeCompare(keyB);
	});
	const subgraphDigestSha256 = sha256Canonical({
		seedEntityId,
		maxHops,
		hasCycle,
		visitedEntityIds: sortedVisited,
		traversedEdges: sortedEdges,
	});

	return {
		visitedEntityIds,
		traversedEdgeCount: traversedEdges.length,
		hasCycle,
		subgraphDigestSha256,
	};
}

export class LightRagGraphService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch6FeatureRepository<LightRagGraphPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly remoteGraphQueryFn?: RemoteGraphQueryFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateLightRagGraphInput,
	): Promise<{
		record: FeatureStateRow<LightRagGraphPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateLightRagGraphSchema.parse(rawInput);

		const fullTraversal = traverseBoundedMultiHop(
			input.entities,
			input.edges,
			input.seedEntityId,
			input.maxHops,
		);

		if (input.rejectCycles && fullTraversal.hasCycle) {
			throw new LightRagGraphError(
				400,
				'GRAPH_CYCLE_DETECTED',
				`Cycle detected in graph namespace '${input.graphNamespace}' and rejectCycles is enabled.`,
			);
		}

		const { result: queryOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			queryLatencyMs: number;
			queryMode: 'hybrid-multi-hop' | 'local-1hop-fallback';
		}>(
			async () => {
				if (this.remoteGraphQueryFn) {
					const queried = await this.remoteGraphQueryFn({
						graphNamespace: input.graphNamespace,
						seedEntityId: input.seedEntityId,
						maxHops: input.maxHops,
					});
					return { queryLatencyMs: queried.queryLatencyMs, queryMode: 'hybrid-multi-hop' };
				}
				return {
					queryLatencyMs: input.simulatedQueryLatencyMs,
					queryMode: 'hybrid-multi-hop',
				};
			},
			() => ({
				queryLatencyMs: Math.max(1, Date.now() - startedAt),
				queryMode: 'local-1hop-fallback',
			}),
		);

		const effectiveTraversal = degradedFallbackUsed
			? traverseBoundedMultiHop(input.entities, input.edges, input.seedEntityId, 1)
			: fullTraversal;

		const slaTargetMet = queryOutcome.queryLatencyMs < 200;
		const cloudEvent = buildCloudEventEnvelope({
			type: LIGHTRAG_GRAPH_EVENT_TYPE,
			source: '/nrj8n/rag/lightrag-graph',
			subject: `${input.graphNamespace}:${input.seedEntityId}`,
			tenantId: principal.tenantId,
			data: {
				graphNamespace: input.graphNamespace,
				seedEntityId: input.seedEntityId,
				maxHops: input.maxHops,
				visitedCount: effectiveTraversal.visitedEntityIds.length,
				traversedEdgeCount: effectiveTraversal.traversedEdgeCount,
				hasCycle: effectiveTraversal.hasCycle,
				queryMode: queryOutcome.queryMode,
				queryLatencyMs: queryOutcome.queryLatencyMs,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: LightRagGraphPayload = {
			graphNamespace: input.graphNamespace,
			seedEntityId: input.seedEntityId,
			maxHops: input.maxHops,
			entities: input.entities,
			edges: input.edges,
			visitedEntityIds: effectiveTraversal.visitedEntityIds,
			traversedEdgeCount: effectiveTraversal.traversedEdgeCount,
			hasCycle: effectiveTraversal.hasCycle,
			subgraphDigestSha256: effectiveTraversal.subgraphDigestSha256,
			queryMode: queryOutcome.queryMode,
			queryLatencyMs: queryOutcome.queryLatencyMs,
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
				featureId: 'R03-F28',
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
	): Promise<ReadonlyArray<FeatureStateRow<LightRagGraphPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<LightRagGraphPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateLightRagGraphInput,
	): Promise<{ record: FeatureStateRow<LightRagGraphPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateLightRagGraphSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextMaxHops = input.maxHops ?? existing.payload.maxHops;
		const nextEdges = input.appendEdges
			? [...existing.payload.edges, ...input.appendEdges]
			: existing.payload.edges;

		const traversal = traverseBoundedMultiHop(
			existing.payload.entities,
			nextEdges,
			existing.payload.seedEntityId,
			nextMaxHops,
		);

		const nextPayload: LightRagGraphPayload = {
			...existing.payload,
			maxHops: nextMaxHops,
			edges: nextEdges,
			visitedEntityIds: traversal.visitedEntityIds,
			traversedEdgeCount: traversal.traversedEdgeCount,
			hasCycle: traversal.hasCycle,
			subgraphDigestSha256: traversal.subgraphDigestSha256,
			cloudEvent: buildCloudEventEnvelope({
				type: LIGHTRAG_GRAPH_EVENT_TYPE,
				source: '/nrj8n/rag/lightrag-graph',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					graphNamespace: existing.payload.graphNamespace,
					maxHops: nextMaxHops,
					visitedCount: traversal.visitedEntityIds.length,
					traversedEdgeCount: traversal.traversedEdgeCount,
					hasCycle: traversal.hasCycle,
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
			featureId: 'R03-F28',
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
				featureId: 'R03-F28',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
