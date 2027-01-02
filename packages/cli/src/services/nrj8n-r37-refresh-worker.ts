import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import { randomUUID } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	EMBEDDED_ANALYTICS_EVENT_TYPE,
	Nrj8nMutationCoordinator,
	PostgresBatch5FeatureRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
	nextAnalyticsRefresh,
	qualifyNrj8nTable,
	type EmbeddedAnalyticsPayload,
	type SqlQueryExecutor,
} from 'n8n-core';

import { userHasScopes } from '@/permissions.ee/check-access';
import { Nrj8nR37Provider, r37Digest } from './nrj8n-r37-provider';

interface Job extends Record<string, unknown> {
	tenant_id: string;
	grant_id: string;
	actor_id: string;
	grant_version: number;
	next_due: Date | string;
	attempts: number;
	lease_id: string;
}

@Service()
export class Nrj8nR37RefreshWorker {
	private timer?: ReturnType<typeof setInterval>;
	private running = false;
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly provider: Nrj8nR37Provider,
		private readonly logger: Logger,
	) {}
	start() {
		if (
			this.timer ||
			process.env.NRJ8N_F23_REFRESH_ENABLED !== 'true' ||
			!this.provider.configured ||
			this.source.options.type !== 'postgres'
		)
			return;
		this.timer = setInterval(() => {
			void this.runOnce().catch(() => this.logger.warn('NRJ8N R37 refresh worker unavailable.'));
		}, 5000);
		this.timer.unref();
	}
	@OnShutdown()
	stop() {
		if (this.timer) clearInterval(this.timer);
		this.timer = undefined;
	}
	private async withDb<T>(work: (db: SqlQueryExecutor) => Promise<T>) {
		const runner = this.source.createQueryRunner();
		try {
			await runner.connect();
			return await work(createNrj8nQueryExecutor(runner, this.config.tablePrefix));
		} finally {
			await runner.release();
		}
	}
	private async allowed(job: Job) {
		const manager = this.source.manager,
			actor = await manager.findOne(Person, {
				where: { id: job.actor_id, disabled: false },
				relations: { role: true, authIdentities: true },
			});
		return (
			!!actor &&
			!actor.isPending &&
			!!(await manager.findOneBy(ProjectRelation, {
				projectId: job.tenant_id,
				userId: job.actor_id,
			})) &&
			(await userHasScopes(actor, ['project:update'], false, { projectId: job.tenant_id }, manager))
		);
	}
	private async claim() {
		return await this.withDb(async (db) => {
			const table = qualifyNrj8nTable(db, 'nrj8n_f23_refresh_jobs'),
				grants = qualifyNrj8nTable(db, 'nrj8n_report_schedules_f23');
			const result = await db.query<Job>(
				`WITH next AS(
				SELECT j.tenant_id,j.grant_id FROM ${table} j JOIN ${grants} g ON g.tenant_id=j.tenant_id AND g.id=j.grant_id
				WHERE g.status='active' AND g.version=j.grant_version AND j.next_due IS NOT NULL AND j.available_at<=clock_timestamp()
				AND (j.lease_until IS NULL OR j.lease_until<=clock_timestamp())
				ORDER BY j.available_at,j.grant_id LIMIT 4 FOR UPDATE OF j SKIP LOCKED
			) UPDATE ${table} j SET lease_id=$1::uuid,lease_until=clock_timestamp()+interval '30 seconds',attempts=j.attempts+1
			FROM next WHERE j.tenant_id=next.tenant_id AND j.grant_id=next.grant_id
			RETURNING j.tenant_id,j.grant_id,j.actor_id,j.grant_version,j.next_due,j.attempts,j.lease_id`,
				[randomUUID()],
			);
			return result.rows;
		});
	}
	private async abandon(job: Job, forbidden: boolean) {
		await this.withDb(async (db) => {
			const table = qualifyNrj8nTable(db, 'nrj8n_f23_refresh_jobs');
			await db.query(
				`UPDATE ${table} SET lease_id=NULL,lease_until=NULL,last_error=$5,
				next_due=CASE WHEN $6 THEN NULL ELSE next_due END,
				available_at=CASE WHEN $6 THEN NULL ELSE clock_timestamp()+($7::integer*interval '1 second') END
				WHERE tenant_id=$1 AND grant_id=$2::uuid AND grant_version=$3 AND lease_id=$4::uuid`,
				[
					job.tenant_id,
					job.grant_id,
					job.grant_version,
					job.lease_id,
					forbidden ? 'AUTHORIZATION_REVOKED' : 'R37_UNAVAILABLE',
					forbidden,
					Math.min(3600, 15 * 2 ** Math.min(job.attempts, 8)),
				],
			);
		});
	}
	private async live(job: Job) {
		return await this.withDb(async (db) => {
			const table = qualifyNrj8nTable(db, 'nrj8n_f23_refresh_jobs');
			const lease = await db.query(
				`SELECT grant_id FROM ${table} WHERE tenant_id=$1 AND grant_id=$2::uuid AND grant_version=$3 AND lease_id=$4::uuid AND lease_until>clock_timestamp()`,
				[job.tenant_id, job.grant_id, job.grant_version, job.lease_id],
			);
			if (lease.rowCount !== 1) return null;
			const record = await new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
				db,
				'nrj8n_report_schedules_f23',
			).findById(job.tenant_id, job.grant_id);
			return record?.status === 'active' && record.version === job.grant_version ? record : null;
		});
	}
	private async process(job: Job, provider: NonNullable<ReturnType<Nrj8nR37Provider['optional']>>) {
		const started = performance.now();
		try {
			const record = await this.live(job);
			if (!record) return;
			const principal = { tenantId: job.tenant_id, actorId: job.actor_id };
			const scope = {
				...principal,
				datasetId: record.payload.datasetId,
				dashboardName: record.payload.dashboardName,
				widgetSlugs: [...record.payload.widgetSlugs],
				origins: [...record.payload.allowedOrigins],
			};
			if (
				!(await this.allowed(job)) ||
				!(await provider.authorizeDataset(principal, scope.datasetId, scope.dashboardName, {
					widgetSlugs: scope.widgetSlugs,
					origins: scope.origins,
				}))
			) {
				await this.abandon(job, true);
				return;
			}
			if (!(await this.live(job)) || !(await this.allowed(job))) return;
			const due = (
					job.next_due instanceof Date ? job.next_due : new Date(job.next_due)
				).toISOString(),
				idempotencyKey =
					'f23:' + r37Digest(JSON.stringify([job.tenant_id, job.grant_id, job.grant_version, due]));
			// R37 must deduplicate refresh requests by this stable due-occurrence identity.
			const remoteReceipt = await provider.client.refresh(scope, {
				grantId: job.grant_id,
				grantVersion: job.grant_version,
				idempotencyKey,
			});
			if (!(await this.allowed(job))) {
				await this.abandon(job, true);
				return;
			}
			const receiptHash = r37Digest(remoteReceipt);
			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: this.source.options.type,
				tablePrefix: this.config.tablePrefix,
				createRunner: () => this.source.createQueryRunner(),
			});
			await coordinator.execute(
				{
					...principal,
					operation: 'f23.refresh.complete',
					idempotencyKey,
					request: { grantId: job.grant_id, grantVersion: job.grant_version, due },
				},
				async (db) => {
					const table = qualifyNrj8nTable(db, 'nrj8n_f23_refresh_jobs');
					const next = nextAnalyticsRefresh(record.payload.refreshCron, new Date()).toISOString();
					const result = await db.query(
						`UPDATE ${table} SET next_due=$5,available_at=$5,lease_id=NULL,lease_until=NULL,attempts=0,last_error=NULL,last_receipt=$6,last_completed_at=clock_timestamp()
					WHERE tenant_id=$1 AND grant_id=$2::uuid AND grant_version=$3 AND lease_id=$4::uuid AND lease_until>clock_timestamp() RETURNING grant_id`,
						[job.tenant_id, job.grant_id, job.grant_version, job.lease_id, next, receiptHash],
					);
					// Do not finalize a revoked or reconfigured grant's stale lease. Roll back
					// the idempotency reservation as well, preserving retry of a still-live job.
					if (result.rowCount !== 1) throw new Error('Stale R37 refresh lease.');
					await new PostgresUsageLedgerRepository(db).append({
						...principal,
						featureId: 'R03-F23',
						entityId: job.grant_id,
						action: 'refresh_dataset',
						latencyMs: Math.max(0, Math.round(performance.now() - started)),
					});
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: job.tenant_id,
						eventKey: idempotencyKey,
						topic: EMBEDDED_ANALYTICS_EVENT_TYPE,
						payload: { grantId: job.grant_id, grantVersion: job.grant_version, due, receiptHash },
					});
					return { grantId: job.grant_id, receiptHash, nextDue: next };
				},
			);
		} catch {
			await this.abandon(job, false);
		}
	}
	async runOnce() {
		if (this.running || !this.source.isInitialized || this.source.options.type !== 'postgres')
			return 0;
		const provider = this.provider.optional();
		if (!provider) return 0;
		this.running = true;
		try {
			const jobs = await this.claim();
			await Promise.all(jobs.map(async (job) => await this.process(job, provider)));
			return jobs.length;
		} finally {
			this.running = false;
		}
	}
}
