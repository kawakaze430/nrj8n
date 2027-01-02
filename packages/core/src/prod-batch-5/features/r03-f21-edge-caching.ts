import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	EdgeCacheRuntime,
	edgeDigest,
	edgeP95,
	computeLatencyReductionPercent,
	streamEdgeFrames,
} from './r03-f21-edge-runtime';
export { computeLatencyReductionPercent, formatEdgeSseFrame } from './r03-f21-edge-runtime';
export const EDGE_CACHING_EVENT_TYPE =
	'com.kestrel.r03.edge_caching_streaming_latency_optimization.v1' as const;
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Backend = z.enum(['adaptive-lru', 'hybrid-edge', 'redis-cluster']);
export const CreateEdgeCachePolicySchema = z
	.object({
		workspaceId: Ref,
		routeRef: Ref,
		cacheBackend: Backend.default('hybrid-edge'),
		ttlSeconds: z.number().int().min(5).max(300).default(60),
		streamingEnabled: z.boolean().default(true),
	})
	.strict();
export const UpdateEdgeCachePolicySchema = z
	.object({
		version: z.number().int().positive(),
		status: z.enum(['active', 'bypassed', 'archived']),
		ttlSeconds: z.number().int().min(5).max(300).optional(),
	})
	.strict();
const Request = z.object({ requestRef: Ref }).strict(),
	Benchmark = z.object({ requestRef: Ref, samples: z.number().int().min(20).max(100) }).strict();
const Scope = z
	.object({
		tenantId: Ref,
		actorId: Ref,
		workspaceId: Ref,
		routeRef: Ref,
		routeRevision: Ref,
		requestRef: Ref,
		requestDigest: Hex,
		authEpoch: Ref,
		safeRead: z.literal(true),
		cacheable: z.boolean(),
		streamable: z.boolean(),
		benchmarkFixture: z.boolean(),
		expiresAtMs: z.number().int().positive(),
	})
	.strict();
export type VerifiedEdgeRequest = z.infer<typeof Scope>;
export type CreateEdgeCachePolicyInput = z.input<typeof CreateEdgeCachePolicySchema>;
export type UpdateEdgeCachePolicyInput = z.input<typeof UpdateEdgeCachePolicySchema>;
type P = { tenantId: string; actorId: string };
type Action = 'create' | 'read' | 'policy' | 'benchmark';
type Row = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	route_ref: string;
	cache_backend: z.infer<typeof Backend>;
	ttl_seconds: number;
	streaming_enabled: boolean;
	status: 'active' | 'bypassed' | 'archived';
	version: number;
};
export interface EdgeCacheAuthority {
	authorize(p: P, workspaceId: string, routeRef: string, action: Action): Promise<boolean>;
	/** Resolve the trust boundary from a native registered read-only resource,
	 * never from a caller URL, headers, credentials or claimed cache key. */
	resolve(
		p: P,
		workspaceId: string,
		routeRef: string,
		requestRef: string,
	): Promise<VerifiedEdgeRequest | null>;
	load(
		p: P,
		scope: VerifiedEdgeRequest,
		signal: AbortSignal,
	): Promise<{ binding: string; value: unknown }>;
	stream(
		p: P,
		scope: VerifiedEdgeRequest,
		signal: AbortSignal,
	): AsyncIterable<{ binding: string; value: unknown }>;
}
export class EdgeCachingError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'EdgeCachingError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new EdgeCachingError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f21_policies'),
	runs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_perf_benchmark_runs_f21');
async function read(db: SqlQueryExecutor, p: P, id: string, lock = false) {
	const r = (
		await db.query<Row>(
			`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR SHARE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!r) throw fail('EDGE_NOT_FOUND', 'Edge policy unavailable.', 404);
	return r;
}
export function edgeRequestBinding(s: VerifiedEdgeRequest) {
	return edgeDigest([
		'f21-scope-v1',
		s.tenantId,
		s.actorId,
		s.workspaceId,
		s.routeRef,
		s.routeRevision,
		s.requestRef,
		s.requestDigest,
		s.authEpoch,
		s.safeRead,
		s.cacheable,
		s.streamable,
		s.benchmarkFixture,
	]);
}
function policyView(r: Row) {
	return {
		id: r.id,
		workspaceId: r.workspace_id,
		routeRef: r.route_ref,
		backend: r.cache_backend,
		ttlSeconds: r.ttl_seconds,
		streamingEnabled: r.streaming_enabled,
		status: r.status,
		version: r.version,
	};
}
export class EdgeCachingService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: EdgeCacheAuthority,
		private readonly runtime: EdgeCacheRuntime,
	) {}
	private async allow(p: P, w: string, r: string, action: Action) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, r, action), true))
			throw fail('EDGE_ACCESS_DENIED', 'Edge resource access denied.', 403);
	}
	private async scope(p: P, r: Row, ref: string, action: Action) {
		await this.allow(p, r.workspace_id, r.route_ref, action);
		if (r.status === 'archived') throw fail('EDGE_ARCHIVED', 'Edge route is archived.');
		const resolved = await this.authority.resolve(p, r.workspace_id, r.route_ref, ref);
		if (!resolved) throw fail('EDGE_SCOPE_MISMATCH', 'Native resource unavailable.', 403);
		const s = Scope.parse(resolved);
		if (
			s.tenantId !== p.tenantId ||
			s.actorId !== p.actorId ||
			s.workspaceId !== r.workspace_id ||
			s.routeRef !== r.route_ref ||
			s.requestRef !== ref ||
			s.expiresAtMs <= Date.now() ||
			s.expiresAtMs > Date.now() + 3600000
		)
			throw fail('EDGE_SCOPE_MISMATCH', 'Native request/authorization scope mismatch.', 403);
		return s;
	}
	private async stillAllowed(p: P, r: Row, s: VerifiedEdgeRequest, action: Action) {
		const current = await read(this.db, p, r.id);
		if (
			s.expiresAtMs <= Date.now() ||
			current.version !== r.version ||
			edgeRequestBinding(await this.scope(p, current, s.requestRef, action)) !==
				edgeRequestBinding(s)
		)
			throw fail('EDGE_SCOPE_CHANGED', 'Route or authorization changed during request.', 409);
	}
	private loader(p: P, s: VerifiedEdgeRequest) {
		return async (signal: AbortSignal) => {
			const output = await this.authority.load(p, s, signal);
			if (output.binding !== edgeRequestBinding(s))
				throw fail('EDGE_ORIGIN_SCOPE', 'Native response scope mismatch.', 403);
			return output.value;
		};
	}
	async create(p: P, key: string, raw: unknown) {
		const started = Date.now();
		const i = CreateEdgeCachePolicySchema.parse(raw);
		await this.allow(p, i.workspaceId, i.routeRef, 'create');
		return await this.coordinator.execute(
			{ ...p, operation: 'f21.create', idempotencyKey: key, request: i },
			async (db) => {
				await this.allow(p, i.workspaceId, i.routeRef, 'create');
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${table(db)}(tenant_id,id,workspace_id,route_ref,cache_backend,ttl_seconds,streaming_enabled,status,version) VALUES($1,$2,$3,$4,$5,$6,$7,'active',1)`,
					[
						p.tenantId,
						id,
						i.workspaceId,
						i.routeRef,
						i.cacheBackend,
						i.ttlSeconds,
						i.streamingEnabled,
					],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F21',
					entityId: id,
					action: 'policy_create',
					latencyMs: Math.max(0, Date.now() - started),
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f21-policy:' + id + ':1',
					topic: EDGE_CACHING_EVENT_TYPE,
					payload: { action: 'policy_created', id, version: 1 },
				});
				return { id, status: 'active', version: 1 };
			},
		);
	}
	async update(p: P, id: string, key: string, raw: unknown) {
		const started = Date.now();
		Id.parse(id);
		const i = UpdateEdgeCachePolicySchema.parse(raw),
			r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.route_ref, 'policy');
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f21.update',
				idempotencyKey: key,
				request: { id, version: i.version, status: i.status, ttlSeconds: i.ttlSeconds ?? null },
			},
			async (db) => {
				await this.allow(p, r.workspace_id, r.route_ref, 'policy');
				const changed = await db.query(
					`UPDATE ${table(db)} SET status=$3,ttl_seconds=COALESCE($4,ttl_seconds),version=version+1 WHERE tenant_id=$1 AND id=$2 AND version=$5 AND status<>'archived' RETURNING version`,
					[p.tenantId, id, i.status, i.ttlSeconds ?? null, i.version],
				);
				if (changed.rowCount !== 1)
					throw fail('EDGE_VERSION_CONFLICT', 'Edge policy changed or is archived.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F21',
					entityId: id,
					action: 'policy_update',
					latencyMs: Math.max(0, Date.now() - started),
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f21-policy:' + id + ':' + (i.version + 1),
					topic: EDGE_CACHING_EVENT_TYPE,
					payload: { action: 'policy_updated', id, version: i.version + 1, status: i.status },
				});
				return { id, status: i.status, version: i.version + 1 };
			},
		);
	}
	async getById(p: P, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.allow(p, r.workspace_id, r.route_ref, 'read');
		return policyView(r);
	}
	async execute(p: P, id: string, raw: unknown, signal?: AbortSignal) {
		Id.parse(id);
		const { requestRef } = Request.parse(raw),
			r = await read(this.db, p, id),
			scope = await this.scope(p, r, requestRef, 'read');
		const key = edgeDigest(['f21-cache-v1', r.id, r.version, edgeRequestBinding(scope)]),
			result = await this.runtime.read(key, this.loader(p, scope), {
				ttlMs: r.ttl_seconds * 1000,
				authExpiresAt: scope.expiresAtMs,
				cacheable: scope.cacheable && r.status === 'active',
				useRemote: r.cache_backend !== 'adaptive-lru',
				signal,
			});
		await this.stillAllowed(p, r, scope, 'read');
		if (signal?.aborted) throw fail('EDGE_CANCELLED', 'Request cancelled.', 408);
		return { value: result.value, source: result.source, remoteDegraded: result.remoteDegraded };
	}
	async *stream(p: P, id: string, raw: unknown, signal?: AbortSignal) {
		Id.parse(id);
		const { requestRef } = Request.parse(raw),
			r = await read(this.db, p, id),
			s = await this.scope(p, r, requestRef, 'read');
		if (!r.streaming_enabled || !s.streamable || r.status !== 'active')
			throw fail('EDGE_STREAM_DISABLED', 'Streaming not authorized.', 403);
		const authority = this.authority,
			binding = edgeRequestBinding(s);
		const open = async function* (cancel: AbortSignal) {
			for await (const item of authority.stream(p, s, cancel)) {
				if (item.binding !== binding)
					throw fail('EDGE_ORIGIN_SCOPE', 'Native stream scope mismatch.', 403);
				yield item.value;
			}
		};
		for await (const frame of streamEdgeFrames(open, signal)) {
			await this.stillAllowed(p, r, s, 'read');
			if (signal?.aborted) throw fail('EDGE_CANCELLED', 'Request cancelled.', 408);
			yield frame;
		}
	}
	async benchmark(p: P, id: string, key: string, raw: unknown, signal?: AbortSignal) {
		const commenced = Date.now();
		const deadline = AbortSignal.timeout(20000),
			cancel = signal ? AbortSignal.any([signal, deadline]) : deadline;
		Id.parse(id);
		const input = Benchmark.parse(raw),
			r = await read(this.db, p, id),
			s = await this.scope(p, r, input.requestRef, 'benchmark');
		if (!s.benchmarkFixture || !s.cacheable || r.status !== 'active')
			throw fail(
				'EDGE_BENCHMARK_DENIED',
				'Only an authorized safe read-only fixture may be benchmarked.',
				403,
			);
		const baseline: number[] = [],
			optimized: number[] = [],
			loader = this.loader(p, s),
			k = edgeDigest(['f21-benchmark', randomUUID(), r.id, r.version, edgeRequestBinding(s)]);
		const samples = async (a: number[], cacheable: boolean) => {
			for (let i = 0; i < input.samples; i++) {
				if (cancel.aborted) throw fail('EDGE_CANCELLED', 'Benchmark cancelled or timed out.', 408);
				await this.stillAllowed(p, r, s, 'benchmark');
				const started = performance.now();
				await this.runtime.read(k, loader, {
					ttlMs: r.ttl_seconds * 1000,
					authExpiresAt: s.expiresAtMs,
					cacheable,
					useRemote: r.cache_backend !== 'adaptive-lru',
					signal: cancel,
				});
				a.push(Math.max(0.001, performance.now() - started));
			}
		};
		await samples(baseline, false);
		await samples(optimized, true);
		await this.stillAllowed(p, r, s, 'benchmark');
		const baselineP95 = edgeP95(baseline),
			optimizedP95 = edgeP95(optimized),
			reduction = computeLatencyReductionPercent(baselineP95, optimizedP95),
			slaTargetMet = reduction >= 40;
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f21.benchmark',
				idempotencyKey: key,
				request: {
					id,
					requestRef: s.requestRef,
					sampleCount: input.samples,
					binding: edgeRequestBinding(s),
					policyVersion: r.version,
				},
			},
			async (db) => {
				await this.allow(p, r.workspace_id, r.route_ref, 'benchmark');
				const current = await read(db, p, id, true);
				if (current.version !== r.version || current.status !== 'active')
					throw fail('EDGE_SCOPE_CHANGED', 'Policy changed during benchmark.');
				const runId = randomUUID();
				await db.query(
					`INSERT INTO ${runs(db)}(tenant_id,id,policy_id,policy_version,request_digest,scope_binding,route_revision,sample_count,baseline_json,optimized_json,baseline_p95_ms,optimized_p95_ms,reduction_percent,sla_target_met,measurement_kind) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,$12,$13,$14,'authorized_fixture')`,
					[
						p.tenantId,
						runId,
						id,
						r.version,
						s.requestDigest,
						edgeRequestBinding(s),
						s.routeRevision,
						input.samples,
						canonicalNrj8nJson(baseline),
						canonicalNrj8nJson(optimized),
						baselineP95,
						optimizedP95,
						reduction,
						slaTargetMet,
					],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F21',
					entityId: runId,
					action: 'benchmark',
					latencyMs: Math.max(0, Date.now() - commenced),
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: runId,
					topic: EDGE_CACHING_EVENT_TYPE,
					payload: {
						id: runId,
						policyId: id,
						baselineP95,
						optimizedP95,
						reduction,
						slaTargetMet,
						measurementKind: 'authorized_fixture',
					},
				});
				return {
					id: runId,
					baselineP95,
					optimizedP95,
					reduction,
					slaTargetMet,
					sampleCount: input.samples,
					measurementKind: 'authorized_fixture',
				};
			},
		);
	}
	async list(p: P, w: string, limit = 50, offset = 0) {
		Ref.parse(w);
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw fail('EDGE_PAGE_INVALID', 'Invalid policy page.', 400);
		const rows = (
			await this.db.query<Row>(
				`SELECT * FROM ${table(this.db)} WHERE tenant_id=$1 AND workspace_id=$2 ORDER BY id LIMIT $3 OFFSET $4`,
				[p.tenantId, w, limit, offset],
			)
		).rows;
		const result = [];
		for (const r of rows)
			if (await this.authority.authorize(p, w, r.route_ref, 'read')) result.push(policyView(r));
		return result;
	}
}
