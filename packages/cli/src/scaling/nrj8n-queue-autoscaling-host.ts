import { LicenseState, Logger } from '@n8n/backend-common';
import { DatabaseConfig, GlobalConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectPoolSettings,
	ProjectRelation,
	type EntityManager,
} from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	AutoscalingValidationError,
	KubernetesQueueAutoscaler,
	parseNativeQueueScalingConfig,
	QueueModeAutoscalingService,
	Nrj8nMutationCoordinator,
	createNrj8nQueryExecutor,
	InstanceSettings,
	type NativeQueueScalingBinding,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
import { ScalingService } from '@/scaling/scaling.service';

type Principal = { tenantId: string; actorId: string };
function admissionFailure() {
	return new AutoscalingValidationError(
		'Queue membership or telemetry unavailable.',
		'SCALE_PROVIDER_UNAVAILABLE',
		503,
	);
}
@Service()
export class Nrj8nQueueAutoscalingHost {
	private timer: ReturnType<typeof setTimeout> | undefined;
	private stopped = true;
	private lastWarningAt = 0;
	constructor(
		private readonly source: DataSource,
		private readonly database: DatabaseConfig,
		private readonly global: GlobalConfig,
		private readonly license: LicenseState,
		private readonly scaling: ScalingService,
		private readonly instance: InstanceSettings,
		private readonly logger: Logger,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	async authorizeProject(p: Principal) {
		return await this.acl(this.source.manager, p);
	}
	private async acl(manager: EntityManager, p: Principal, b?: NativeQueueScalingBinding) {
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
		if (b) {
			if (
				this.global.executions.mode !== 'queue' ||
				!this.global.queue.workerPool.enabled ||
				!this.license.isWorkerPoolsLicensed() ||
				b.tenantId !== p.tenantId
			)
				return false;
			const assigned = await manager.find(ProjectPoolSettings, {
				where: { defaultPool: b.poolName },
				select: { projectId: true },
			});
			if (assigned.length !== 1 || assigned[0].projectId !== p.tenantId) return false;
		}
		try {
			return await userHasScopes(
				actor,
				['project:update'],
				false,
				{ projectId: p.tenantId },
				manager,
			);
		} catch {
			return false;
		}
	}
	private async queue(b: NativeQueueScalingBinding) {
		// Do not trust total counts until actual jobs prove dedicated project scope.
		const q = await this.scaling.getOrCreateQueue(b.queueName);
		const before = await q.getJobCounts(),
			size = before.waiting + before.active;
		if (!Number.isSafeInteger(size) || size < 0 || size > 10000) throw admissionFailure();
		const jobs = size === 0 ? [] : await q.getJobs(['waiting', 'active'], 0, size);
		const after = await q.getJobCounts();
		if (
			before.waiting !== after.waiting ||
			before.active !== after.active ||
			jobs.length !== size ||
			jobs.some((job) => !job || job.data.projectId !== b.tenantId)
		)
			throw admissionFailure();
		return { waiting: before.waiting, active: before.active };
	}

	context(p: Principal, scheduled = false) {
		if (!this.ready)
			throw new AutoscalingValidationError(
				'Native queue autoscaling requires PostgreSQL.',
				'SCALE_PROVIDER_UNAVAILABLE',
				503,
			);
		let config: ReturnType<typeof parseNativeQueueScalingConfig>;
		try {
			config = parseNativeQueueScalingConfig(process.env.NRJ8N_F06_KUBERNETES ?? '');
		} catch {
			throw new AutoscalingValidationError(
				'Native dedicated autoscaling deployments not configured.',
				'SCALE_PROVIDER_UNAVAILABLE',
				503,
			);
		}
		const source = this.source,
			db = createNrj8nQueryExecutor(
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
				this.database.tablePrefix,
			);
		let tx: ReturnType<DataSource['createQueryRunner']> | undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.database.tablePrefix,
			createRunner: () => {
				tx = source.createQueryRunner();
				return tx;
			},
		});
		const provider = new KubernetesQueueAutoscaler(
			config,
			p,
			(name) => process.env[name],
			async (b) => await this.queue(b),
			async (actor, b, action) =>
				(!scheduled || action !== 'dispatch' || (!this.stopped && this.instance.isLeader)) &&
				(await this.acl(tx?.isTransactionActive ? tx.manager : source.manager, actor, b)),
		);
		return {
			service: new QueueModeAutoscalingService(
				db,
				coordinator,
				provider.authorize,
				provider.observe,
			),
			provider,
			db,
		};
	}
	/** Explicitly enabled only on main. DB lease and Kubernetes CAS remain
	 * authoritative during leadership changes and late responses. */
	start() {
		if (process.env.NRJ8N_F06_AUTO_TICK !== 'true' || !this.ready || !this.stopped) return;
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
	private warnHeld() {
		const now = Date.now();
		if (now - this.lastWarningAt >= 60000) {
			this.lastWarningAt = now;
			this.logger.warn(
				'NRJ8N F06 autoscaling held; inspect scoped policy and provider availability.',
			);
		}
	}
	private async tick() {
		try {
			if (
				this.stopped ||
				!this.instance.isLeader ||
				this.global.executions.mode !== 'queue' ||
				process.env.NRJ8N_F06_AUTO_TICK !== 'true'
			)
				return;
			const config = parseNativeQueueScalingConfig(process.env.NRJ8N_F06_KUBERNETES ?? '');
			for (const binding of config.bindings) {
				if (this.stopped || !this.instance.isLeader) break;
				try {
					for (const actorId of binding.workerActors) {
						const p = { tenantId: binding.tenantId, actorId };
						if (!(await this.acl(this.source.manager, p, binding))) continue;
						const { service, provider } = this.context(p, true),
							policy = await service.findByQueue(p, binding.queueName);
						if (!policy || policy.status === 'paused') break;
						if (policy.intent?.status === 'queued') {
							await service.dispatch(p, policy.intent.id, provider);
							break;
						}
						if (!this.instance.isLeader) break;
						const plan = await service.reconcile(
							p,
							policy.id,
							'f06-tick:' + policy.id + ':' + policy.version,
							policy.version,
						);
						if (plan?.result.intentId && this.instance.isLeader && !this.stopped)
							await service.dispatch(p, plan.result.intentId, provider);
						break;
					}
				} catch {
					this.warnHeld();
				}
			}
		} catch {
			this.warnHeld();
		} finally {
			this.schedule(15000);
		}
	}
}
