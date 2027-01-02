import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, SharedWorkflow, type EntityManager } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	ConfiguredF11Authority,
	TelemetryMeteringService,
	UsageMeteringError,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	qualifyNrj8nTable,
	type UsageAuthorizer,
	type UsageEvidenceProvider,
	type UsageExporter,
	type UsageSource,
	type SqlQueryExecutor,
} from 'n8n-core';

import { userHasScopes } from '@/permissions.ee/check-access';

type Principal = { tenantId: string; actorId: string };
const unavailable = () =>
	new UsageMeteringError(503, 'USAGE_AUTHORITY_UNAVAILABLE', 'Native usage authority unavailable.');
const denied = () =>
	new UsageMeteringError(403, 'USAGE_ACCESS_DENIED', 'Usage event access denied.');

class SourceCursor {
	private readonly table: string;
	constructor(private readonly db: SqlQueryExecutor) {
		this.table = qualifyNrj8nTable(db, 'nrj8n_usage_source_cursors_f11');
	}
	async current(tenant: string, source: UsageSource) {
		await this.db.query(
			`INSERT INTO ${this.table}(tenant_id,source) VALUES($1,$2) ON CONFLICT DO NOTHING`,
			[tenant, source],
		);
		const result = await this.db.query<{ cursor: string | null; version: string }>(
			`SELECT cursor,version::text AS version FROM ${this.table} WHERE tenant_id=$1 AND source=$2`,
			[tenant, source],
		);
		if (!result.rows[0]) throw unavailable();
		return result.rows[0];
	}
	async advance(tenant: string, source: UsageSource, oldVersion: string, nextCursor: string) {
		return (
			(
				await this.db.query(
					`UPDATE ${this.table} SET cursor=$4,version=version+1,updated_at=clock_timestamp()
			WHERE tenant_id=$1 AND source=$2 AND version=$3::bigint RETURNING tenant_id`,
					[tenant, source, oldVersion, nextCursor],
				)
			).rowCount === 1
		);
	}
}

@Service()
export class Nrj8nMeteringHost {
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
			return new ConfiguredF11Authority(
				process.env.NRJ8N_F11_AUTHORITY ?? '',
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
	context(tenant: string, active: () => boolean = () => true, collector?: Principal) {
		if (!this.ready) throw unavailable();
		const source = this.source,
			rawConfig = process.env.NRJ8N_F11_AUTHORITY,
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
		const authorize: UsageAuthorizer = async (p, eventSource, eventId, action, event) => {
			if (!active() || process.env.NRJ8N_F11_AUTHORITY !== rawConfig || p.tenantId !== tenant)
				return false;
			const worker =
				collector !== undefined &&
				collector.actorId === p.actorId &&
				collector.tenantId === p.tenantId;
			if (action === 'export' && !worker) return false;
			if (
				event &&
				(event.tenantId !== tenant || event.source !== eventSource || event.eventId !== eventId)
			)
				return false;
			if (!authority.allowed(p, eventSource, event?.workflowId, worker)) return false;
			const actor = await this.member(p, manager());
			if (!actor) return false;
			if (action === 'rollup')
				return await userHasScopes(
					actor,
					['project:manageMembers'],
					false,
					{ projectId: tenant },
					manager(),
				);
			if (
				!(await userHasScopes(
					actor,
					[action === 'read' ? 'project:read' : 'project:update'],
					false,
					{ projectId: tenant },
					manager(),
				))
			)
				return false;
			if (!event) return true;
			if (
				!(await manager().existsBy(SharedWorkflow, {
					projectId: tenant,
					workflowId: event.workflowId,
				}))
			)
				return false;
			return await userHasScopes(
				actor,
				[action === 'read' ? 'workflow:read' : 'workflow:update'],
				false,
				{ workflowId: event.workflowId },
				manager(),
			);
		};
		const evidence: UsageEvidenceProvider = {
			read: async (p, s, id) => {
				if (!(await authorize(p, s, id, 'ingest'))) throw denied();
				const signed = await authority.evidence.read(p, s, id);
				if (signed && !(await authorize(p, s, id, 'ingest', signed.evidence))) throw denied();
				return signed;
			},
			resolveSigner: async (p, s, keyId) => await authority.evidence.resolveSigner(p, s, keyId),
		};
		const exporter: UsageExporter = {
			lookup: async (p, request) => {
				if (!(await authorize(p, null, null, 'export'))) throw denied();
				return await authority.exporter.lookup(p, request);
			},
			send: async (p, request, event) => {
				if (!(await authorize(p, event.source, event.eventId, 'export', event))) throw denied();
				return await authority.exporter.send(p, request, event);
			},
		};
		return {
			service: new TelemetryMeteringService(
				db,
				coordinator,
				authorize,
				evidence,
				collector ? exporter : null,
			),
			rate: new PostgresTenantRateLimiter(db, { capacity: 120, refillPerSecond: 4 }),
			authority,
			cursor: new SourceCursor(db),
			authorize,
		};
	}
	async collectConfigured(collector: Principal, active: () => boolean = () => true) {
		if (
			!this.ready ||
			!active() ||
			!this.authority()
				.collectors()
				.some((w) => w.tenantId === collector.tenantId && w.actorId === collector.actorId) ||
			!(await this.member(collector, this.source.manager))
		)
			return { ingested: 0, exported: 0, held: 0 };
		const ctx = this.context(collector.tenantId, active, collector);
		if (!(await ctx.rate.consume(collector.tenantId, 'f11:collector')).allowed)
			return { ingested: 0, exported: 0, held: 0 };
		let ingested = 0,
			exported = 0,
			held = 0;
		for (const source of ctx.authority.pollSources(collector)) {
			if (!active()) break;
			try {
				if (!(await ctx.authorize(collector, source, null, 'ingest'))) throw denied();
				const cursor = await ctx.cursor.current(collector.tenantId, source);
				const page = await ctx.authority.page(collector, source, cursor.cursor);
				for (const eventId of page.eventIds) {
					if (!active()) throw denied();
					const result = await ctx.service.create(
						collector,
						'f11-source:' + source + ':' + eventId,
						{ source, eventId },
					);
					if (!result.deduplicated && !result.result.eventDeduplicated) ingested++;
				}
				if (page.nextCursor && page.nextCursor !== cursor.cursor && active()) {
					if (
						!(await ctx.cursor.advance(collector.tenantId, source, cursor.version, page.nextCursor))
					)
						held++;
				}
			} catch {
				held++;
				this.warn();
			}
		}
		for (let i = 0; i < 10 && active(); i++) {
			try {
				const result = await ctx.service.dispatch(collector);
				if (!result) break;
				if (result.status === 'exported') exported++;
				else {
					held++;
					break;
				}
			} catch {
				held++;
				this.warn();
				break;
			}
		}
		return { ingested, exported, held };
	}
	start() {
		if (!this.ready || !this.stopped || process.env.NRJ8N_F11_AUTO_TICK !== 'true') return;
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
		this.logger.warn('NRJ8N signed usage collection held; inspect source and export receipts.');
	}
	private async tick() {
		const active = () =>
			!this.stopped && this.instance.isLeader && process.env.NRJ8N_F11_AUTO_TICK === 'true';
		try {
			if (!active()) return;
			for (const collector of this.authority().collectors()) {
				if (!active()) break;
				try {
					await this.collectConfigured(collector, active);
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
