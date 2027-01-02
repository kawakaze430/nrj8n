import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, type EntityManager } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	AgentRunError,
	ConfiguredF04Authority,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresFeatureStateRepository,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	dispatchAgentRunBatch,
	assertAgentRunIntegrity,
	type AgentRunAuthorizer,
	type AgentOrchestrationPayload,
	type R38InferenceFn,
	type McpReadOnlyToolAdapter,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';

type Principal = { tenantId: string; actorId: string };

@Service()
export class Nrj8nAgentHost {
	private timer: ReturnType<typeof setTimeout> | undefined;
	private stopped = true;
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

	private async native(p: Principal, manager: EntityManager = this.source.manager) {
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!actor ||
			actor.isPending ||
			!(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId }))
		)
			return false;
		return await userHasScopes(
			actor,
			['project:update'],
			false,
			{ projectId: p.tenantId },
			manager,
		);
	}
	async authorizeUser(p: Principal) {
		if (!this.ready) return false;
		return await this.native(p);
	}
	private authority() {
		try {
			return new ConfiguredF04Authority(
				process.env.NRJ8N_F04_AUTHORITY ?? '',
				(name) => process.env[name],
			);
		} catch {
			throw new AgentRunError(503, 'F04_PROVIDER_UNAVAILABLE', 'Agent authority is unavailable.');
		}
	}
	context(tenantId: string, active: () => boolean = () => true, worker?: Principal) {
		if (!this.ready)
			throw new AgentRunError(503, 'F04_PROVIDER_UNAVAILABLE', 'Native agent requires PostgreSQL.');
		const rawConfig = process.env.NRJ8N_F04_AUTHORITY;
		const authority = this.authority(),
			encryptionKey = authority.encryptionKey(tenantId),
			source = this.source;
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
		const repo = new PostgresFeatureStateRepository<AgentOrchestrationPayload>(
			db,
			'nrj8n_core_f04_state_f04',
		);
		const manager = () => (tx?.isTransactionActive ? tx.manager : source.manager);
		const nativeAllowed = async (p: Principal) =>
			active() &&
			process.env.NRJ8N_F04_AUTHORITY === rawConfig &&
			p.tenantId === tenantId &&
			(await this.native(p, manager())) &&
			(worker === undefined ||
				(authority
					.workers()
					.some((w) => w.tenantId === worker.tenantId && w.actorId === worker.actorId) &&
					(await this.native(worker, manager()))));
		const authorize: AgentRunAuthorizer = async (p, route, tools) =>
			(await nativeAllowed(p)) && authority.allowed(p, route, tools);
		const operationCurrent = async (p: Principal, operation: string) => {
			const match = /^agent:([a-f0-9-]{36}):step:(?:[0-9]|1[0-9]|2[0-4])$/i.exec(operation);
			if (!match || !(await nativeAllowed(p))) return false;
			const row = await repo.findById(p.tenantId, match[1]);
			if (!row || row.status !== 'queued' || row.payload.createdBy !== p.actorId) return false;
			assertAgentRunIntegrity(row);
			return await authorize(p, row.payload.modelRoute, row.payload.allowedTools);
		};
		const inference: R38InferenceFn = async (input) => {
			if (!(await operationCurrent(input.principal, input.operationId)))
				throw new AgentRunError(403, 'AGENT_RUN_FORBIDDEN', 'Agent run is no longer authorized.');
			return await authority.inference(input);
		};
		const tools: McpReadOnlyToolAdapter = {
			authorize: async (p, name) => (await nativeAllowed(p)) && authority.toolAllowed(p, name),
			invoke: async (input) => {
				if (!(await operationCurrent(input.principal, input.operationId)))
					throw new AgentRunError(403, 'AGENT_RUN_FORBIDDEN', 'Agent run is no longer authorized.');
				return await authority.tools.invoke(input);
			},
		};
		return {
			db,
			coordinator,
			repo,
			encryptionKey,
			authorize,
			inference,
			tools,
			rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 2 }),
		};
	}

	async dispatchConfigured(worker: Principal, active: () => boolean = () => true) {
		const authority = this.authority();
		if (
			!active() ||
			!authority
				.workers()
				.some((w) => w.tenantId === worker.tenantId && w.actorId === worker.actorId) ||
			!(await this.native(worker))
		)
			return [];
		const ctx = this.context(worker.tenantId, active, worker);
		if (!(await ctx.rate.consume(worker.tenantId, 'f04:worker')).allowed || !active()) return [];
		return await dispatchAgentRunBatch(
			ctx.db,
			ctx.coordinator,
			worker,
			ctx.encryptionKey,
			ctx.authorize,
			ctx.inference,
			ctx.tools,
		);
	}
	start() {
		if (!this.stopped || !this.ready || process.env.NRJ8N_F04_AUTO_TICK !== 'true') return;
		this.stopped = false;
		this.schedule(1000);
	}
	@OnShutdown()
	stop() {
		this.stopped = true;
		if (this.timer !== undefined) clearTimeout(this.timer);
		this.timer = undefined;
	}
	private schedule(delay: number) {
		if (this.stopped) return;
		this.timer = setTimeout(() => {
			void this.tick();
		}, delay);
		this.timer.unref();
	}
	private warn() {
		const now = Date.now();
		if (now - this.lastWarning >= 60000) {
			this.lastWarning = now;
			this.logger.warn('NRJ8N agent worker held; inspect current scope and provider.');
		}
	}
	private async tick() {
		const active = () =>
			!this.stopped && this.instance.isLeader && process.env.NRJ8N_F04_AUTO_TICK === 'true';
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
			this.schedule(1000);
		}
	}
}
