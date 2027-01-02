import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, type EntityManager } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	ConfiguredF12Authority,
	McpContractError,
	McpToolContractService,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	type McpAuthority,
} from 'n8n-core';

import { userHasScopes } from '@/permissions.ee/check-access';

type Principal = { tenantId: string; actorId: string };
const denied = () => new McpContractError(403, 'MCP_FORBIDDEN', 'Tool access denied.');
const unavailable = () =>
	new McpContractError(503, 'MCP_AUTHORITY_UNAVAILABLE', 'Native MCP authority unavailable.');

@Service()
export class Nrj8nMcpContractHost {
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
			return new ConfiguredF12Authority(
				process.env.NRJ8N_F12_AUTHORITY ?? '',
				(name) => process.env[name],
			);
		} catch {
			throw unavailable();
		}
	}
	private async member(p: Principal, manager: EntityManager) {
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
	async authorizeUser(p: Principal) {
		if (!this.ready) return false;
		const actor = await this.member(p, this.source.manager);
		return (
			!!actor && (await userHasScopes(actor, ['project:read'], false, { projectId: p.tenantId }))
		);
	}
	context(tenant: string, active: () => boolean = () => true, worker?: Principal) {
		if (!this.ready) throw unavailable();
		const source = this.source,
			rawConfig = process.env.NRJ8N_F12_AUTHORITY,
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
		const current = (p: Principal) =>
			active() && p.tenantId === tenant && process.env.NRJ8N_F12_AUTHORITY === rawConfig;
		const authorize: McpAuthority['authorize'] = async (p, tool, action) => {
			if (!current(p) || !authority.allowed(p, tool, action)) return false;
			if (
				(action === 'sync' || action === 'dispatch') &&
				(!worker || worker.actorId !== p.actorId || worker.tenantId !== tenant)
			)
				return false;
			const actor = await this.member(p, manager());
			if (!actor) return false;
			return await userHasScopes(
				actor,
				[
					action === 'read'
						? 'project:read'
						: action === 'register' || action === 'revoke'
							? 'project:manageMembers'
							: 'project:update',
				],
				false,
				{ projectId: tenant },
				manager(),
			);
		};
		const requirePermission = async (
			p: Principal,
			tool: string,
			action: Parameters<McpAuthority['authorize']>[2],
		) => {
			if (!(await authorize(p, tool, action))) throw denied();
		};
		const workerAccess = async (tool: string) => {
			if (!worker) throw denied();
			await requirePermission(worker, tool, 'dispatch');
		};
		const mounted: McpAuthority = {
			authorize,
			readDefinition: async (p, input) => {
				await requirePermission(p, input.toolName, 'register');
				return await authority.readDefinition(p, input);
			},
			syncRegistry: async (p, contract, digest, op) => {
				await requirePermission(p, contract.toolName, 'sync');
				return await authority.syncRegistry(p, contract, digest, op);
			},
			revokeRegistry: async (p, contract, digest, op) => {
				await requirePermission(p, contract.toolName, 'sync');
				return await authority.revokeRegistry(p, contract, digest, op);
			},
			readInput: async (p, ref) => {
				if (!current(p)) throw denied();
				const actor = await this.member(p, manager());
				if (
					!actor ||
					!(await userHasScopes(actor, ['project:update'], false, { projectId: tenant }, manager()))
				)
					throw denied();
				return await authority.readInput(p, ref);
			},
			verifyCapability: async (p, r) => {
				await requirePermission(p, r.toolName, 'invoke');
				return await authority.verifyCapability(p, r);
			},
			verifyApproval: async (p, r) => {
				await requirePermission(p, r.toolName, 'invoke');
				return await authority.verifyApproval(p, r);
			},
			canInvokeIdempotently: async (p, r) => {
				await workerAccess(r.toolName);
				await requirePermission(p, r.toolName, 'invoke');
				return await authority.canInvokeIdempotently(p, r);
			},
			lookupInvocation: async (p, r) => {
				await workerAccess(r.toolName);
				if (r.tenantId !== tenant || p.tenantId !== tenant || r.actorId !== p.actorId)
					throw denied();
				return await authority.lookupInvocation(p, r);
			},
			invoke: async (p, r, input) => {
				await workerAccess(r.toolName);
				await requirePermission(p, r.toolName, 'invoke');
				return await authority.invoke(p, r, input);
			},
			resolveSigner: async (p, r, keyId) => await authority.resolveSigner(p, r, keyId),
			readOutput: async (p, r, receipt) => {
				await requirePermission(p, r.toolName, 'read');
				return await authority.readOutput(p, r, receipt);
			},
		};
		return {
			service: new McpToolContractService(db, coordinator, mounted),
			rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 2 }),
		};
	}
	async dispatchConfigured(
		worker: Principal,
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
		if (!(await ctx.rate.consume(worker.tenantId, 'f12:worker')).allowed) return [];
		const result: unknown[] = [];
		for (const kind of ['revoke', 'sync', 'invoke'] as const) {
			for (let count = 0; count < 5 && active(); count++) {
				try {
					const item = await ctx.service.dispatch(worker, kind);
					if (!item) break;
					result.push(item);
				} catch {
					this.warn();
					break;
				}
			}
		}
		return result;
	}
	start() {
		if (!this.ready || !this.stopped || process.env.NRJ8N_F12_AUTO_TICK !== 'true') return;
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
		this.logger.warn(
			'NRJ8N typed MCP worker held; inspect registry, capability, approval and receipt.',
		);
	}
	private async tick() {
		const active = () =>
			!this.stopped && this.instance.isLeader && process.env.NRJ8N_F12_AUTO_TICK === 'true';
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
