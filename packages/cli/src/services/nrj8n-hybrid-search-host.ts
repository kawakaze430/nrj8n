import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, type EntityManager } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	ConfiguredF14Authority,
	HybridSearchError,
	HybridSearchService,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	type HybridSearchAuthority,
	type HybridSearchPrincipal,
} from 'n8n-core';

import { userHasScopes } from '@/permissions.ee/check-access';

const unavailable = () =>
	new HybridSearchError(503, 'SEARCH_AUTHORITY_UNAVAILABLE', 'Native search unavailable.');
const denied = () => new HybridSearchError(403, 'SEARCH_FORBIDDEN', 'Search index access denied.');

@Service()
export class Nrj8nHybridSearchHost {
	private stopped = true;
	private timer: ReturnType<typeof setTimeout> | undefined;
	private lastWarning = 0;
	constructor(
		private readonly source: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly instance: InstanceSettings,
		private readonly logger: Logger,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	private authority() {
		try {
			return new ConfiguredF14Authority(
				process.env.NRJ8N_F14_AUTHORITY ?? '',
				(name) => process.env[name],
			);
		} catch {
			throw unavailable();
		}
	}
	private async member(p: HybridSearchPrincipal, manager: EntityManager) {
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!actor ||
			actor.isPending ||
			!(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId }))
		)
			return null;
		return actor;
	}
	async authorizeUser(p: HybridSearchPrincipal) {
		if (!this.ready) return false;
		const actor = await this.member(p, this.source.manager);
		return (
			!!actor && (await userHasScopes(actor, ['project:read'], false, { projectId: p.tenantId }))
		);
	}
	context(tenant: string, active: () => boolean = () => true, worker?: HybridSearchPrincipal) {
		if (!this.ready) throw unavailable();
		const source = this.source,
			raw = process.env.NRJ8N_F14_AUTHORITY,
			authority = this.authority();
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
			this.databaseConfig.tablePrefix,
		);
		let tx: ReturnType<DataSource['createQueryRunner']> | undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.databaseConfig.tablePrefix,
			createRunner: () => {
				tx = source.createQueryRunner();
				return tx;
			},
		});
		const manager = () => (tx?.isTransactionActive ? tx.manager : source.manager);
		const authorize: HybridSearchAuthority['authorize'] = async (p, index, action) => {
			if (
				!active() ||
				p.tenantId !== tenant ||
				raw !== process.env.NRJ8N_F14_AUTHORITY ||
				!authority.allowed(p, index, action)
			)
				return false;
			if (
				action === 'sync' &&
				(!worker || worker.actorId !== p.actorId || worker.tenantId !== tenant)
			)
				return false;
			const actor = await this.member(p, manager());
			if (!actor) return false;
			return await userHasScopes(
				actor,
				[
					action === 'index'
						? 'project:manageMembers'
						: action === 'sync'
							? 'project:update'
							: 'project:read',
				],
				false,
				{ projectId: tenant },
				manager(),
			);
		};
		const requireAccess = async (
			p: HybridSearchPrincipal,
			index: string,
			action: Parameters<HybridSearchAuthority['authorize']>[2],
		) => {
			if (!(await authorize(p, index, action))) throw denied();
		};
		const mounted: HybridSearchAuthority = {
			authorize,
			resolveDocument: async (p, input) => {
				if (
					!(await authorize(p, input.indexName, 'index')) &&
					!(await authorize(p, input.indexName, 'sync'))
				)
					throw denied();
				return await authority.resolveDocument(p, input);
			},
			syncIndex: async (p, doc, operationId) => {
				await requireAccess(p, doc.indexName, 'sync');
				return await authority.syncIndex(p, doc, operationId);
			},
			resolveIndex: async (p, index) => {
				if (!(await authorize(p, index, 'query')) && !(await authorize(p, index, 'read')))
					throw denied();
				return await authority.resolveIndex(p, index);
			},
			lexical: async (p, scope, id, query, limit) => {
				await requireAccess(p, scope.indexName, 'query');
				return await authority.lexical(p, scope, id, query, limit);
			},
			vector: async (p, scope, id, query, limit) => {
				await requireAccess(p, scope.indexName, 'query');
				return await authority.vector(p, scope, id, query, limit);
			},
			filterAuthorized: async (p, scope, candidates) => {
				if (
					!(await authorize(p, scope.indexName, 'query')) &&
					!(await authorize(p, scope.indexName, 'read'))
				)
					throw denied();
				return await authority.filterAuthorized(p, scope, candidates);
			},
		};
		return {
			service: new HybridSearchService(db, coordinator, mounted),
			rate: new PostgresTenantRateLimiter(db, { capacity: 120, refillPerSecond: 10 }),
		};
	}
	async dispatchConfigured(
		worker: HybridSearchPrincipal,
		active: () => boolean = () => true,
	): Promise<unknown[]> {
		if (
			!this.ready ||
			!active() ||
			!this.authority()
				.workers()
				.some((w) => w.tenantId === worker.tenantId && w.actorId === worker.actorId) ||
			!(await this.member(worker, this.source.manager))
		)
			return [];
		const ctx = this.context(worker.tenantId, active, worker);
		if (!(await ctx.rate.consume(worker.tenantId, 'f14:worker')).allowed) return [];
		const result: unknown[] = [];
		for (let count = 0; count < 5 && active(); count++) {
			try {
				const item = await ctx.service.dispatch(worker);
				if (!item) break;
				result.push(item);
			} catch {
				this.warn();
				break;
			}
		}
		return result;
	}
	start() {
		if (!this.ready || !this.stopped || process.env.NRJ8N_F14_AUTO_TICK !== 'true') return;
		this.stopped = false;
		this.schedule();
	}
	@OnShutdown()
	stop() {
		this.stopped = true;
		if (this.timer !== undefined) clearTimeout(this.timer);
		this.timer = undefined;
	}
	private schedule() {
		if (this.stopped) return;
		this.timer = setTimeout(() => {
			void this.tick();
		}, 1000);
		this.timer.unref();
	}
	private warn() {
		if (Date.now() - this.lastWarning < 60000) return;
		this.lastWarning = Date.now();
		this.logger.warn('NRJ8N hybrid index worker held; inspect current R24/F52 evidence.');
	}
	private async tick() {
		const active = () =>
			!this.stopped && this.instance.isLeader && process.env.NRJ8N_F14_AUTO_TICK === 'true';
		try {
			if (!active()) return;
			for (const worker of this.authority().workers()) {
				if (!active()) break;
				try {
					await this.dispatchConfigured(worker, active);
				} catch {
					this.warn();
				}
			}
		} catch {
			this.warn();
		} finally {
			this.schedule();
		}
	}
}
