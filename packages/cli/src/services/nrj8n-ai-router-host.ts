import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, SharedWorkflow, type EntityManager } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	AiRouterDlpService,
	ConfiguredF10Authority,
	DlpGuardrailError,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	type AiRouteAuthorizer,
	type AiRouterDlpPrincipal,
	type AiDlpProvider,
	type AiQuoteProvider,
	type R38Gateway,
} from 'n8n-core';

import { createHash } from 'node:crypto';

import { userHasScopes } from '@/permissions.ee/check-access';

const unavailable = () =>
	new DlpGuardrailError(503, 'AI_AUTHORITY_UNAVAILABLE', 'Native AI authority unavailable.');
const denied = () => new DlpGuardrailError(403, 'AI_ROUTE_DENIED', 'AI route access denied.');

@Service()
export class Nrj8nAiRouterHost {
	private stopped = true;
	private timer: ReturnType<typeof setTimeout> | undefined;
	private lastWarning = 0;
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly instance: InstanceSettings,
		private readonly logger: Logger,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	private authority() {
		try {
			return new ConfiguredF10Authority(
				process.env.NRJ8N_F10_AUTHORITY ?? '',
				(name) => process.env[name],
			);
		} catch {
			throw unavailable();
		}
	}
	private async member(p: AiRouterDlpPrincipal, manager: EntityManager) {
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!actor ||
			actor.isPending ||
			!(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId })) ||
			!(await userHasScopes(actor, ['project:update'], false, { projectId: p.tenantId }, manager))
		)
			return null;
		return actor;
	}
	async authorizeUser(p: AiRouterDlpPrincipal) {
		return this.ready && !!(await this.member(p, this.source.manager));
	}
	context(tenantId: string, active: () => boolean = () => true, worker?: AiRouterDlpPrincipal) {
		if (!this.ready) throw unavailable();
		const source = this.source,
			rawConfig = process.env.NRJ8N_F10_AUTHORITY,
			authority = this.authority(),
			requestKey = authority.requestKey(tenantId),
			keyDigest = createHash('sha256').update(requestKey).digest('hex');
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
		const manager = () => (tx?.isTransactionActive ? tx.manager : source.manager);
		const authorize: AiRouteAuthorizer = async (p, workflowId, action) => {
			if (
				!active() ||
				p.tenantId !== tenantId ||
				process.env.NRJ8N_F10_AUTHORITY !== rawConfig ||
				createHash('sha256').update(authority.requestKey(tenantId)).digest('hex') !== keyDigest
			)
				return false;
			if (action === 'dispatch' && (!worker || p.actorId !== worker.actorId)) return false;
			if (!authority.allowed(p, workflowId, action === 'dispatch')) return false;
			const actor = await this.member(p, manager());
			if (
				!actor ||
				!(await manager().existsBy(SharedWorkflow, { projectId: tenantId, workflowId }))
			)
				return false;
			return await userHasScopes(
				actor,
				[action === 'read' || action === 'read_output' ? 'workflow:read' : 'workflow:update'],
				false,
				{ workflowId },
				manager(),
			);
		};
		const dlp: AiDlpProvider = {
			prepare: async (p, scope, op, purpose, value) => {
				if (!(await authorize(p, scope.workflowId, purpose === 'input' ? 'route' : 'dispatch')))
					throw denied();
				return await authority.dlp.prepare(p, scope, op, purpose, value);
			},
			readSanitized: async (p, receipt) => {
				if (
					!(await authorize(
						p,
						receipt.workflowId,
						worker && p.actorId === worker.actorId ? 'dispatch' : 'read_output',
					))
				)
					throw denied();
				return await authority.dlp.readSanitized(p, receipt);
			},
		};
		const quotes: AiQuoteProvider = async (p, scope, limits) => {
			if (!(await authorize(p, scope.workflowId, 'route'))) throw denied();
			return await authority.quotes(p, scope, limits);
		};
		const gateway: R38Gateway = {
			lookup: async (p, request) => {
				if (!(await authorize(p, request.workflowId, 'dispatch'))) throw denied();
				return await authority.gateway.lookup(p, request);
			},
			apply: async (p, request, bytes, signal) => {
				if (!(await authorize(p, request.workflowId, 'dispatch'))) throw denied();
				return await authority.gateway.apply(p, request, bytes, signal);
			},
		};
		const service = new AiRouterDlpService(
			db,
			coordinator,
			authorize,
			dlp,
			quotes,
			authority.budget,
			gateway,
			requestKey,
		);
		requestKey.fill(0);
		// The service clones its key; only its digest remains in the authorization closure.
		return {
			service,
			rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 2 }),
		};
	}
	async dispatchConfigured(
		worker: AiRouterDlpPrincipal,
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
		if (!(await ctx.rate.consume(worker.tenantId, 'f10:worker')).allowed) return [];
		const result = [];
		for (const id of await ctx.service.dispatchCandidates(worker, 5)) {
			if (!active()) break;
			try {
				result.push(await ctx.service.dispatch(worker, id));
			} catch {
				this.warn();
			}
		}
		return result;
	}
	start() {
		if (!this.ready || !this.stopped || process.env.NRJ8N_F10_AUTO_TICK !== 'true') return;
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
		this.logger.warn('NRJ8N guarded AI worker held; inspect authorization and provider receipt.');
	}
	private async tick() {
		const active = () =>
			!this.stopped && this.instance.isLeader && process.env.NRJ8N_F10_AUTO_TICK === 'true';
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
