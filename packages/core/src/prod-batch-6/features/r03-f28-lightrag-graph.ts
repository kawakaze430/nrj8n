import { performance } from 'node:perf_hooks';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch6FeatureRepository } from '../db/batch6-postgres-repository';
import {
	type GraphEdge,
	type GraphEntity,
	normalizeGraph,
	traverseBoundedMultiHop,
} from './r03-f28-graph-traversal';

export { traverseBoundedMultiHop } from './r03-f28-graph-traversal';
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

const EntitySchema = z
	.object({
		id: z.string().min(1).max(128),
		label: z.string().min(1).max(128),
		entityType: z.string().min(1).max(64),
	})
	.strict();
const EdgeSchema = z
	.object({
		source: z.string().min(1).max(128),
		target: z.string().min(1).max(128),
		relation: z.string().min(1).max(64),
		weight: z.number().min(0).max(1).default(1),
	})
	.strict();
export const CreateLightRagGraphSchema = z
	.object({
		graphNamespace: z.string().min(2).max(128),
		seedEntityId: z.string().min(1).max(128),
		maxHops: z.number().int().min(1).max(3).default(2),
		entities: z.array(EntitySchema).min(1).max(200),
		edges: z.array(EdgeSchema).max(500),
		rejectCycles: z.boolean().default(false),
	})
	.strict();
export const UpdateLightRagGraphSchema = z
	.object({
		version: z.number().int().positive(),
		maxHops: z.number().int().min(1).max(3).optional(),
		appendEdges: z.array(EdgeSchema).max(100).optional(),
	})
	.strict();
export type CreateLightRagGraphInput = z.infer<typeof CreateLightRagGraphSchema>;
export type UpdateLightRagGraphInput = z.infer<typeof UpdateLightRagGraphSchema>;
type Principal = { tenantId: string; actorId: string };

export interface LightRagGraphPayload {
	graphNamespace: string;
	seedEntityId: string;
	createdBy: string;
	requestDigest: string;
	maxHops: number;
	rejectCycles: boolean;
	entities: GraphEntity[];
	edges: GraphEdge[];
	visitedEntityIds: string[];
	traversedEdgeCount: number;
	hasCycle: boolean;
	subgraphDigestSha256: string;
	queryMode: 'local-1hop-fallback' | 'hybrid-multi-hop';
	queryLatencyMs: number;
	/** Single sample, not a P95 performance measurement. Null for local fallback. */
	slaTargetMet: boolean | null;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

type GraphScope = {
	namespace: string;
	seedEntityId: string;
	entities: readonly GraphEntity[];
	edges: readonly GraphEdge[];
};
export type GraphAuthorizer = (principal: Principal, scope: GraphScope) => Promise<boolean>;
export type RemoteGraphQueryFn = (request: {
	tenantId: string;
	actorId: string;
	graphNamespace: string;
	seedEntityId: string;
	maxHops: number;
	operationId: string;
	signal: AbortSignal;
}) => Promise<unknown>;
const R42GraphResponse = z
	.object({
		tenantId: z.string(),
		graphNamespace: z.string(),
		seedEntityId: z.string(),
		entities: z.array(EntitySchema).min(1).max(200),
		edges: z.array(EdgeSchema).max(500),
	})
	.strict();

function canonicalInput(raw: CreateLightRagGraphInput) {
	const input = CreateLightRagGraphSchema.parse(raw);
	const graph = normalizeGraph(input.entities, input.edges);
	const traversal = traverseBoundedMultiHop(
		graph.entities,
		graph.edges,
		input.seedEntityId,
		input.maxHops,
	);
	if (input.rejectCycles && traversal.hasCycle)
		throw new LightRagGraphError(400, 'GRAPH_CYCLE_DETECTED', 'Graph contains a cycle.');
	return { ...input, ...graph };
}

function makeEvent(
	tenantId: string,
	subject: string,
	payload: Omit<LightRagGraphPayload, 'cloudEvent'>,
) {
	return buildCloudEventEnvelope({
		type: LIGHTRAG_GRAPH_EVENT_TYPE,
		source: '/nrj8n/rag/lightrag-graph',
		subject,
		tenantId,
		data: {
			graphNamespace: payload.graphNamespace,
			seedEntityId: payload.seedEntityId,
			maxHops: payload.maxHops,
			visitedCount: payload.visitedEntityIds.length,
			traversedEdgeCount: payload.traversedEdgeCount,
			hasCycle: payload.hasCycle,
			queryMode: payload.queryMode,
			queryLatencyMs: payload.queryLatencyMs,
			slaTargetMet: payload.slaTargetMet,
			degradedFallbackUsed: payload.degradedFallbackUsed,
		},
	});
}

function localFallback(
	entities: readonly GraphEntity[],
	edges: readonly GraphEdge[],
	seedEntityId: string,
) {
	const started = performance.now();
	const traversal = traverseBoundedMultiHop(entities, edges, seedEntityId, 1);
	return {
		...traversal,
		queryMode: 'local-1hop-fallback' as const,
		queryLatencyMs: Math.max(0, performance.now() - started),
		slaTargetMet: null,
		degradedFallbackUsed: true,
	};
}

/** The real R42 adapter must return a scoped graph, not its claimed latency.
 * This helper measures the actual call and validates the returned graph and ACL;
 * native worker/provider routing still needs to bind it. */
export async function queryAuthorizedR42Graph(
	principal: Principal,
	graph: GraphScope,
	maxHops: number,
	operationId: string,
	authorize: GraphAuthorizer,
	provider: RemoteGraphQueryFn,
) {
	const normalized = normalizeGraph(graph.entities, graph.edges);
	traverseBoundedMultiHop(normalized.entities, normalized.edges, graph.seedEntityId, maxHops);
	const scope = { ...graph, ...normalized };
	if (!(await authorize(principal, scope)))
		throw new LightRagGraphError(403, 'GRAPH_FORBIDDEN', 'Graph scope denied.');
	const controller = new AbortController();
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		const started = performance.now();
		const raw = await Promise.race([
			provider({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				graphNamespace: graph.namespace,
				seedEntityId: graph.seedEntityId,
				maxHops,
				operationId,
				signal: controller.signal,
			}),
			new Promise<never>((_resolve, reject) => {
				timer = setTimeout(() => {
					controller.abort();
					reject(new Error('R42 query deadline exceeded.'));
				}, 2000);
			}),
		]);
		const latency = Math.max(0, performance.now() - started);
		const result = R42GraphResponse.parse(raw);
		if (
			result.tenantId !== principal.tenantId ||
			result.graphNamespace !== graph.namespace ||
			result.seedEntityId !== graph.seedEntityId
		) {
			throw new LightRagGraphError(
				403,
				'GRAPH_SCOPE_MISMATCH',
				'R42 returned another graph scope.',
			);
		}
		const returned = normalizeGraph(result.entities, result.edges);
		if (
			!(await authorize(principal, {
				namespace: graph.namespace,
				seedEntityId: graph.seedEntityId,
				...returned,
			}))
		) {
			throw new LightRagGraphError(403, 'GRAPH_FORBIDDEN', 'R42 result scope denied.');
		}
		return {
			...returned,
			...traverseBoundedMultiHop(returned.entities, returned.edges, graph.seedEntityId, maxHops),
			queryMode: 'hybrid-multi-hop' as const,
			queryLatencyMs: latency,
			slaTargetMet: latency < 200,
			degradedFallbackUsed: false,
		};
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

export class LightRagGraphService {
	constructor(
		private readonly repo: PostgresBatch6FeatureRepository<LightRagGraphPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}
	async create(principal: Principal, idempotencyKey: string, raw: CreateLightRagGraphInput) {
		const started = performance.now(),
			input = canonicalInput(raw);
		const requestDigest = sha256Canonical({ actorId: principal.actorId, input });
		const replay = (record: FeatureStateRow<LightRagGraphPayload>) => {
			if (
				record.payload.createdBy !== principal.actorId ||
				record.payload.requestDigest !== requestDigest
			)
				throw new LightRagGraphError(
					409,
					'IDEMPOTENCY_PAYLOAD_CONFLICT',
					'Graph key already belongs to another request.',
				);
			return { record, deduplicated: true, latencyMs: Math.max(0, performance.now() - started) };
		};
		const prior = await this.repo.findByIdempotencyKey(principal.tenantId, idempotencyKey);
		if (prior) return replay(prior);
		const data: Omit<LightRagGraphPayload, 'cloudEvent'> = {
			...input,
			createdBy: principal.actorId,
			requestDigest,
			...localFallback(input.entities, input.edges, input.seedEntityId),
		};
		const payload: LightRagGraphPayload = {
			...data,
			cloudEvent: makeEvent(principal.tenantId, idempotencyKey, data),
		};
		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});
		if (deduplicated) return replay(row);
		const latencyMs = Math.max(0, performance.now() - started);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F28',
			entityId: row.id,
			action: 'create_local_fallback',
			latencyMs,
		});
		return { record: row, deduplicated: false, latencyMs };
	}
	async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}
	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}
	async update(principal: Principal, id: string, raw: UpdateLightRagGraphInput) {
		const input = UpdateLightRagGraphSchema.parse(raw);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing || existing.payload.createdBy !== principal.actorId)
			throw new LightRagGraphError(404, 'GRAPH_NOT_FOUND', 'Graph not found.');
		const graph = normalizeGraph(existing.payload.entities, [
			...existing.payload.edges,
			...(input.appendEdges ?? []),
		]);
		const maxHops = input.maxHops ?? existing.payload.maxHops;
		const traversal = traverseBoundedMultiHop(
			graph.entities,
			graph.edges,
			existing.payload.seedEntityId,
			maxHops,
		);
		if (existing.payload.rejectCycles && traversal.hasCycle)
			throw new LightRagGraphError(400, 'GRAPH_CYCLE_DETECTED', 'Graph contains a cycle.');
		const data = {
			...existing.payload,
			...graph,
			maxHops,
			...localFallback(graph.entities, graph.edges, existing.payload.seedEntityId),
		};
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: { ...data, cloudEvent: makeEvent(principal.tenantId, id, data) },
		});
		if (!updated) throw new LightRagGraphError(409, 'GRAPH_CHANGED', 'Graph changed concurrently.');
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F28',
			entityId: id,
			action: 'update_local_fallback',
			latencyMs: 0,
		});
		return { record: updated, latencyMs: 0 };
	}
	async delete(principal: Principal, id: string): Promise<{ deleted: boolean; latencyMs: number }> {
		const row = await this.repo.findById(principal.tenantId, id);
		if (!row || row.payload.createdBy !== principal.actorId)
			return { deleted: false, latencyMs: 0 };
		throw new LightRagGraphError(
			409,
			'GRAPH_HISTORY_IMMUTABLE',
			'Graph history cannot be deleted.',
		);
	}
}

function repoFor(db: SqlQueryExecutor) {
	return new PostgresBatch6FeatureRepository<LightRagGraphPayload>(
		db,
		'nrj8n_graph_sync_entities_f28',
	);
}
function scopeFor(payload: LightRagGraphPayload): GraphScope {
	return {
		namespace: payload.graphNamespace,
		seedEntityId: payload.seedEntityId,
		entities: payload.entities,
		edges: payload.edges,
	};
}
async function enqueue(db: SqlQueryExecutor, row: FeatureStateRow<LightRagGraphPayload>) {
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: row.tenantId,
		eventKey: `r42:${row.id}:v${row.version}`,
		topic: 'nrj8n.r42.enrich',
		payload: { graphId: row.id, version: row.version, namespace: row.payload.graphNamespace },
	});
}
export async function createLightRagGraphTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: Principal,
	key: string,
	raw: CreateLightRagGraphInput,
	authorize: GraphAuthorizer,
) {
	const input = canonicalInput(raw);
	const scope = {
		namespace: input.graphNamespace,
		seedEntityId: input.seedEntityId,
		entities: input.entities,
		edges: input.edges,
	};
	if (!(await authorize(principal, scope)))
		throw new LightRagGraphError(403, 'GRAPH_FORBIDDEN', 'Graph scope denied.');
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.r42.create',
			idempotencyKey: key,
			request: { digest: sha256Canonical(canonicalNrj8nJson(input)) },
		},
		async (db) => {
			const service = new LightRagGraphService(repoFor(db), new PostgresUsageLedgerRepository(db));
			const result = await service.create(principal, key, input);
			if (!result.deduplicated) await enqueue(db, result.record);
			return {
				graphId: result.record.id,
				version: result.record.version,
				queryMode: result.record.payload.queryMode,
			};
		},
	);
}
export async function updateLightRagGraphTransaction(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: Principal,
	id: string,
	key: string,
	raw: UpdateLightRagGraphInput,
	authorize: GraphAuthorizer,
) {
	const input = UpdateLightRagGraphSchema.parse(raw);
	const prior = await repoFor(db).findById(principal.tenantId, id);
	if (
		!prior ||
		prior.payload.createdBy !== principal.actorId ||
		!(await authorize(principal, scopeFor(prior.payload)))
	)
		throw new LightRagGraphError(404, 'GRAPH_NOT_FOUND', 'Graph not found.');
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.r42.update',
			idempotencyKey: key,
			request: {
				id,
				version: input.version,
				...(input.maxHops === undefined ? {} : { maxHops: input.maxHops }),
				...(input.appendEdges ? { appendEdges: input.appendEdges } : {}),
			},
		},
		async (transaction) => {
			const repo = repoFor(transaction),
				row = await repo.findById(principal.tenantId, id);
			if (!row || row.payload.createdBy !== principal.actorId)
				throw new LightRagGraphError(404, 'GRAPH_NOT_FOUND', 'Graph not found.');
			const graph = normalizeGraph(row.payload.entities, [
				...row.payload.edges,
				...(input.appendEdges ?? []),
			]);
			if (
				!(await authorize(principal, {
					namespace: row.payload.graphNamespace,
					seedEntityId: row.payload.seedEntityId,
					...graph,
				}))
			)
				throw new LightRagGraphError(403, 'GRAPH_FORBIDDEN', 'Graph scope denied.');
			const updated = await new LightRagGraphService(
				repo,
				new PostgresUsageLedgerRepository(transaction),
			).update(principal, id, input);
			await enqueue(transaction, updated.record);
			return {
				graphId: updated.record.id,
				version: updated.record.version,
				queryMode: updated.record.payload.queryMode,
			};
		},
	);
}
