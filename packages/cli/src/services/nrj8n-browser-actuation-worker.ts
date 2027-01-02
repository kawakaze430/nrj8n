import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, SharedWorkflow, WorkflowEntity } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	BrowserActuationService,
	ConfiguredBrowserActuationAuthority,
	createNrj8nQueryExecutor,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	type BrowserScope,
} from 'n8n-core';

import { userHasScopes } from '@/permissions.ee/check-access';

type Principal = { tenantId: string; actorId: string };

/** Internal leader-only scheduler. Durable leases and signed R15 receipts
 * remain authoritative. No browser-facing dispatch or resume endpoint. */
@Service()
export class Nrj8nBrowserActuationWorker {
	private stopped = true;
	private timer: ReturnType<typeof setTimeout> | undefined;
	private busy = false;
	private lastWarning = 0;

	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly settings: InstanceSettings,
		private readonly logger: Logger,
	) {}

	private active() {
		return this.settings.isLeader && process.env.NRJ8N_F60_AUTO_DISPATCH === 'true' &&
			this.source.isInitialized && this.source.options.type === 'postgres';
	}

	private warnHeld() {
		if (Date.now() - this.lastWarning < 60000) return;
		this.lastWarning = Date.now();
		this.logger.warn('NRJ8N R15 dispatch or native wait sync held; inspect configured scope and durable receipts.');
	}

	private async authorize(p: Principal, scope: BrowserScope) {
		if (p.tenantId !== scope.tenantId || scope.workspaceId !== p.tenantId) return false;
		const manager = this.source.manager;
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false }, relations: { role: true, authIdentities: true },
		});
		if (!actor || actor.isPending ||
			!(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId })) ||
			!(await manager.existsBy(SharedWorkflow, { projectId: p.tenantId, workflowId: scope.workflowId, role: 'workflow:owner' }))) return false;
		const workflow = await manager.findOne(WorkflowEntity, {
			where: { id: scope.workflowId, isArchived: false }, select: { id: true, nodes: true },
		});
		return !!workflow?.nodes.some(node => node.id === scope.nodeId) &&
			(await userHasScopes(actor, ['workflow:update'], false, { workflowId: scope.workflowId }, manager));
	}

	async runOnce(continueRun: () => boolean = () => true) {
		if (!this.active() || this.busy || !continueRun()) return 0;
		this.busy = true;
		const raw = process.env.NRJ8N_R15_AUTHORITY ?? '';
		const current = () => this.active() && continueRun() && raw === (process.env.NRJ8N_R15_AUTHORITY ?? '');
		let authority: ConfiguredBrowserActuationAuthority | undefined;
		let completed = 0;
		try {
			const transport: typeof fetch = async (input, init) => {
				if (!current()) throw new Error('R15 worker inactive.');
				return await fetch(input, init);
			};
			authority = new ConfiguredBrowserActuationAuthority(
				raw, name => process.env[name],
				async (p, scope, action) => current() && action === 'worker' && await this.authorize(p, scope),
				transport,
			);
			const source = this.source;
			const db = createNrj8nQueryExecutor({
				async query(sql, params) {
					const runner = source.createQueryRunner();
					try { return await runner.query(sql, params, true); }
					finally { await runner.release(); }
				},
			}, this.config.tablePrefix);
			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type, tablePrefix: this.config.tablePrefix,
				createRunner: () => source.createQueryRunner(),
			});
			const service = new BrowserActuationService(db, coordinator, authority, authority.encryptionKey);
			const plan = authority.configuredWorkers();
			if (plan.heldTenants.length) this.warnHeld();
			const limiter = new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 1 });
			const processTenant = async (p: Principal) => {
				if (!current()) return 0;
				let done = 0;
				try {
					const admission = await limiter.consume(p.tenantId, 'f60:worker:' + p.actorId);
					if (!admission.allowed || !current()) return done;
				} catch { this.warnHeld(); return done; }
				// Prioritize acknowledged human pause/terminal delivery over new launches.
				try { if (await service.syncNext(p)) done++; }
				catch { this.warnHeld(); }
				if (!current()) return done;
				try { if (await service.dispatchNext(p)) done++; }
				catch { this.warnHeld(); }
				return done;
			};
			for (let index = 0; index < plan.workers.length && current(); index += 4) {
				const counts = await Promise.all(plan.workers.slice(index, index + 4).map(processTenant));
				completed += counts.reduce((sum, count) => sum + count, 0);
			}
			return completed;
		} finally {
			authority?.encryptionKey.fill(0);
			this.busy = false;
		}
	}

	start() {
		if (!this.stopped || process.env.NRJ8N_F60_AUTO_DISPATCH !== 'true' ||
			!this.source.isInitialized || this.source.options.type !== 'postgres') return;
		this.stopped = false;
		this.schedule(1000);
	}

	@OnShutdown()
	stop() {
		this.stopped = true;
		if (this.timer) clearTimeout(this.timer);
		this.timer = undefined;
	}

	private schedule(delay: number) {
		if (this.stopped) return;
		this.timer = setTimeout(() => {
			this.tick().catch(() => this.warnHeld());
		}, delay);
		this.timer.unref();
	}

	private async tick() {
		try { await this.runOnce(() => !this.stopped); }
		catch { this.warnHeld(); }
		finally { this.schedule(5000); }
	}
}
