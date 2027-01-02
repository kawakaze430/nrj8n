import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, type EntityManager } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	ConfiguredR01PdfRenderer,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PdfExportError,
	R01PdfExportWorker,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	readDurablePdfDownload,
	PostgresBatch5FeatureRepository,
	type PdfExportJobPayload,
	type PdfExportAuthorizer,
} from 'n8n-core';

import { userHasScopes } from '@/permissions.ee/check-access';

type Principal = { tenantId: string; actorId: string };

@Service()
export class Nrj8nR01PdfHost {
	private timer: ReturnType<typeof setTimeout> | undefined;
	private stopped = true;
	private lastWarning = 0;
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly instance: InstanceSettings,
		private readonly logger: Logger,
	) {}

	private assertReady() {
		if (!this.source.isInitialized || this.source.options.type !== 'postgres') {
			throw new PdfExportError(503, 'PDF_UNAVAILABLE', 'Native PDF export requires PostgreSQL.');
		}
	}

	private async authorize(p: Principal, manager: EntityManager = this.source.manager) {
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
		this.assertReady();
		return await this.authorize(p);
	}

	private database() {
		this.assertReady();
		const source = this.source;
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
		return {
			db,
			coordinator,
			manager: () => (tx?.isTransactionActive ? tx.manager : source.manager),
		};
	}

	async admit(p: Principal, bucket: string) {
		if (!(await this.authorizeUser(p)))
			throw new PdfExportError(403, 'PDF_EXPORT_DENIED', 'PDF export access denied.');
		const { db } = this.database();
		return await new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 1 }).consume(
			p.tenantId,
			'f24:' + bucket,
		);
	}

	async download(p: Principal, id: string) {
		const { db } = this.database();
		return await readDurablePdfDownload(db, p, id, async (actor) => await this.authorize(actor));
	}

	async snapshot(p: Principal, id: string) {
		if (!(await this.authorizeUser(p)))
			throw new PdfExportError(403, 'PDF_EXPORT_DENIED', 'PDF export access denied.');
		const { db } = this.database();
		const row = await new PostgresBatch5FeatureRepository<PdfExportJobPayload>(
			db,
			'nrj8n_document_export_jobs_f24',
		).findById(p.tenantId, id);
		if (!row) return null;
		return {
			id: row.id,
			status: row.status,
			version: row.version,
			artifactMimeType: row.payload.artifactMimeType,
			artifactChecksumSha256: row.payload.artifactChecksumSha256,
			degradedFallbackUsed: row.payload.degradedFallbackUsed,
		};
	}

	workerContext(active: () => boolean = () => true) {
		const { db, coordinator, manager } = this.database();
		const renderer = new ConfiguredR01PdfRenderer(
			process.env.NRJ8N_F24_R01_AUTHORITY ?? '',
			(name) => process.env[name],
		);
		const workers = renderer.workers();
		const authorize: PdfExportAuthorizer = async (p, action) =>
			active() &&
			(action !== 'render' ||
				workers.some((w) => w.tenantId === p.tenantId && w.actorId === p.actorId)) &&
			(await this.authorize(p, manager()));
		return {
			worker: new R01PdfExportWorker(db, coordinator, authorize, renderer),
			workers,
			rate: new PostgresTenantRateLimiter(db, { capacity: 30, refillPerSecond: 1 }),
		};
	}

	start() {
		if (
			!this.stopped ||
			process.env.NRJ8N_F24_RENDER_WORKER !== 'true' ||
			!this.source.isInitialized ||
			this.source.options.type !== 'postgres'
		)
			return;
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
			this.logger.warn('NRJ8N PDF render held; inspect scoped authority and verified manifest.');
		}
	}
	private async tick() {
		const active = () =>
			!this.stopped && this.instance.isLeader && process.env.NRJ8N_F24_RENDER_WORKER === 'true';
		try {
			if (!active()) return;
			const { worker, workers, rate } = this.workerContext(active);
			for (const p of workers) {
				if (!active()) break;
				try {
					const admission = await rate.consume(p.tenantId, 'f24:provider');
					if (admission.allowed && active()) await worker.dispatch(p);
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
