import { RedisClientService } from '@n8n/backend-services';
import { DatabaseConfig, GlobalConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	SharedWorkflow,
	WorkflowEntity,
	type EntityManager,
} from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	EdgeCacheRuntime,
	EdgeCachingError,
	EdgeCachingService,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	edgeDigest,
	edgeRequestBinding,
	type EdgeCacheAuthority,
	type VerifiedEdgeRequest,
} from 'n8n-core';
import { z } from 'zod';
import { userHasScopes } from '@/permissions.ee/check-access';
import { NativeEdgeRedisBackend } from './nrj8n-edge-redis-backend';

const routes = ['workflow-overview', 'workflow-node-index'] as const;
const Benchmarks = z
	.array(
		z
			.object({
				tenantId: z.string().regex(/^[A-Za-z0-9_.:-]{1,160}$/),
				workflowId: z.string().regex(/^[A-Za-z0-9_.:-]{1,160}$/),
			})
			.strict(),
	)
	.max(100);
const Id = z
	.string()
	.regex(/^[A-Za-z0-9_.:-]{1,160}$/)
	.refine((v) => v !== '.' && v !== '..' && v !== '__proto__' && v !== 'constructor');
type P = { tenantId: string; actorId: string };
type Metadata = Pick<
	WorkflowEntity,
	'id' | 'name' | 'versionId' | 'versionCounter' | 'updatedAt' | 'activeVersionId' | 'isArchived'
>;
const unavailable = () =>
	new EdgeCachingError(503, 'EDGE_UNAVAILABLE', 'Native edge cache unavailable.');
const denied = () =>
	new EdgeCachingError(403, 'EDGE_ACCESS_DENIED', 'Edge resource access denied.');
const changed = () =>
	new EdgeCachingError(
		409,
		'EDGE_SCOPE_CHANGED',
		'Workflow or authorization changed during request.',
	);
const revision = (w: Metadata) =>
	edgeDigest([
		w.id,
		w.name,
		w.versionId,
		w.versionCounter,
		w.updatedAt.toISOString(),
		w.activeVersionId,
		w.isArchived,
	]);
const projection = (w: Pick<WorkflowEntity, 'nodes' | 'connections'> & Metadata) => {
	if (!Array.isArray(w.nodes) || w.nodes.length > 2048)
		throw new EdgeCachingError(
			400,
			'EDGE_RESOURCE_LIMIT',
			'Workflow exceeds bounded edge projection.',
		);
	return {
		workflowId: w.id,
		name: w.name,
		versionId: w.versionId,
		updatedAt: w.updatedAt.toISOString(),
		published: w.activeVersionId !== null,
		archived: w.isArchived,
		nodeCount: w.nodes.length,
		connectionSourceCount: Object.keys(w.connections ?? {}).length,
	};
};
@Service()
export class Nrj8nEdgeCacheHost {
	private runtime?: EdgeCacheRuntime;
	private remote?: NativeEdgeRedisBackend;
	private configuration?: string;
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly global: GlobalConfig,
		private readonly redis: RedisClientService,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	@OnShutdown()
	stop() {
		this.remote?.close();
		this.remote = undefined;
		this.runtime = undefined;
		this.configuration = undefined;
	}
	private configuredRuntime() {
		const raw = process.env.NRJ8N_F21_CACHE_KEY,
			remoteEnabled = process.env.NRJ8N_F21_REMOTE_CACHE === 'true';
		if (!raw || !/^[a-f0-9]{64}$/.test(raw)) throw unavailable();
		const configKey = edgeDigest([raw, remoteEnabled]);
		if (this.runtime && this.configuration === configKey) return this.runtime;
		this.stop();
		if (remoteEnabled) {
			try {
				this.remote = NativeEdgeRedisBackend.fromHost(this.redis, this.global);
			} catch {
				this.remote = undefined;
			}
		}
		this.runtime = new EdgeCacheRuntime(Buffer.from(raw, 'hex'), this.remote);
		this.configuration = configKey;
		return this.runtime;
	}
	private async member(p: P, write: boolean, manager: EntityManager) {
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (!actor || actor.isPending) return null;
		const relation = await manager.findOne(ProjectRelation, {
			where: { projectId: p.tenantId, userId: p.actorId },
			relations: { role: true },
		});
		if (
			!relation ||
			!(await userHasScopes(
				actor,
				[write ? 'project:manageMembers' : 'project:read'],
				false,
				{ projectId: p.tenantId },
				manager,
			))
		)
			return null;
		return { actor, relation };
	}
	async authorizeUser(p: P) {
		return this.ready && !!(await this.member(p, false, this.source.manager));
	}
	private async scope(
		p: P,
		w: string,
		route: string,
		requestRef: string,
	): Promise<VerifiedEdgeRequest | null> {
		if (w !== p.tenantId || !routes.some((r) => r === route) || !Id.safeParse(requestRef).success)
			return null;
		const manager = this.source.manager,
			member = await this.member(p, false, manager);
		if (!member) return null;
		const share = await manager.findOneBy(SharedWorkflow, { projectId: w, workflowId: requestRef });
		if (!share) return null;
		if (
			!(await userHasScopes(member.actor, ['workflow:read'], false, { projectId: w }, manager)) ||
			!(await userHasScopes(
				member.actor,
				['workflow:read'],
				false,
				{ workflowId: requestRef },
				manager,
			))
		)
			return null;
		const row = await manager.findOne(WorkflowEntity, {
			where: { id: requestRef },
			select: {
				id: true,
				name: true,
				versionId: true,
				versionCounter: true,
				updatedAt: true,
				activeVersionId: true,
				isArchived: true,
			},
		});
		if (!row) return null;
		let benchmarks: z.infer<typeof Benchmarks>;
		try {
			benchmarks = Benchmarks.parse(JSON.parse(process.env.NRJ8N_F21_BENCHMARK_FIXTURES ?? '[]'));
		} catch {
			throw unavailable();
		}
		return {
			tenantId: p.tenantId,
			actorId: p.actorId,
			workspaceId: w,
			routeRef: route,
			routeRevision: revision(row),
			requestRef,
			requestDigest: edgeDigest(['workflow-safe-projection-v1', route, requestRef]),
			authEpoch: edgeDigest([
				member.actor.id,
				member.actor.role.slug,
				member.actor.sessionGeneration ?? 0,
				member.relation.role.slug,
				member.relation.updatedAt.toISOString(),
				share.role,
				share.updatedAt.toISOString(),
			]),
			safeRead: true,
			cacheable: true,
			streamable: route === 'workflow-node-index',
			benchmarkFixture: benchmarks.some((b) => b.tenantId === w && b.workflowId === requestRef),
			expiresAtMs: Date.now() + 60000,
		};
	}
	private async load(p: P, s: VerifiedEdgeRequest, signal: AbortSignal) {
		if (signal.aborted) throw changed();
		const scoped = await this.scope(p, s.workspaceId, s.routeRef, s.requestRef);
		if (
			!scoped ||
			edgeRequestBinding(scoped) !== edgeRequestBinding(s) ||
			s.expiresAtMs <= Date.now()
		)
			throw changed();
		const row = await this.source.manager.findOne(WorkflowEntity, {
			where: { id: s.requestRef },
			select: [
				'id',
				'name',
				'versionId',
				'versionCounter',
				'updatedAt',
				'activeVersionId',
				'isArchived',
				'nodes',
				'connections',
			],
		});
		if (!row || revision(row) !== s.routeRevision || signal.aborted) throw changed();
		const summary = projection(row),
			nodes =
				s.routeRef === 'workflow-node-index'
					? row.nodes.map((n, index) => ({
							index,
							id: n.id ?? null,
							type: typeof n.type === 'string' ? n.type : 'unknown',
							typeVersion: Number.isFinite(n.typeVersion) ? n.typeVersion : null,
							disabled: !!n.disabled,
						}))
					: [];
		return { summary, nodes };
	}
	context(tenant: string) {
		if (!this.ready) throw unavailable();
		const source = this.source,
			runtime = this.configuredRuntime(),
			configKey = this.configuration;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, true);
					} finally {
						await runner.release();
					}
				},
			},
			this.config.tablePrefix,
		);
		let tx: ReturnType<DataSource['createQueryRunner']> | undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.config.tablePrefix,
			createRunner: () => {
				tx = source.createQueryRunner();
				return tx;
			},
		});
		const valid = () =>
			configKey === this.configuration &&
			edgeDigest([
				process.env.NRJ8N_F21_CACHE_KEY ?? '',
				process.env.NRJ8N_F21_REMOTE_CACHE === 'true',
			]) === configKey;
		const loadNative = async (p: P, s: VerifiedEdgeRequest, signal: AbortSignal) =>
			await this.load(p, s, signal);
		const authority: EdgeCacheAuthority = {
			authorize: async (p, w, r, a) =>
				valid() &&
				p.tenantId === tenant &&
				w === tenant &&
				routes.some((x) => x === r) &&
				!!(await this.member(
					p,
					a !== 'read',
					tx?.isTransactionActive ? tx.manager : source.manager,
				)),
			resolve: async (p, w, r, q) =>
				valid() && p.tenantId === tenant ? await this.scope(p, w, r, q) : null,
			load: async (p, s, signal) => {
				if (!valid() || p.tenantId !== tenant) throw denied();
				const result = await loadNative(p, s, signal);
				return {
					binding: edgeRequestBinding(s),
					value: s.routeRef === 'workflow-overview' ? result.summary : result,
				};
			},
			async *stream(p, s, signal) {
				if (!valid() || p.tenantId !== tenant || s.routeRef !== 'workflow-node-index')
					throw denied();
				const result = await loadNative(p, s, signal),
					binding = edgeRequestBinding(s);
				yield { binding, value: { kind: 'summary', summary: result.summary } };
				for (let i = 0; i < result.nodes.length; i += 32) {
					if (signal.aborted || !valid()) throw changed();
					yield {
						binding,
						value: { kind: 'nodes', offset: i, nodes: result.nodes.slice(i, i + 32) },
					};
				}
			},
		};
		return {
			service: new EdgeCachingService(db, coordinator, authority, runtime),
			rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 3 }),
			benchmarkRate: new PostgresTenantRateLimiter(db, { capacity: 2, refillPerSecond: 1 / 60 }),
			routes: [...routes],
		};
	}
}
