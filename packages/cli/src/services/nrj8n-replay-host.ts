import { Logger, parseFlatted } from '@n8n/backend-common';
import { ExecutionRedactionServiceProxy, type RedactableExecution } from '@n8n/backend-services';
import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	ExecutionData,
	ExecutionEntity,
	Person,
	ProjectRelation,
	SharedWorkflow,
	type EntityManager,
} from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresBatch2FeatureRepository,
	PostgresTenantRateLimiter,
	ReplayDebuggerError,
	canonicalReplayJson,
	createNrj8nQueryExecutor,
	dispatchReplayPreview,
	replayDigest,
	runNativeReplayPreview,
	type ReplayAuthorizer,
	type ReplayDebuggerPayload,
	type ReplayPayloadLoader,
} from 'n8n-core';
import type { WorkflowExecuteMode } from 'n8n-workflow';
import { z } from 'zod';

import { userHasScopes } from '@/permissions.ee/check-access';

type Principal = { tenantId: string; actorId: string };
const Limits = { payload: 64 * 1024, workflow: 256 * 1024 };
const Binding = z
	.object({
		tenantId: z.string().min(1).max(255),
		workerActorId: z.string().min(1).max(255),
		keyEnv: z.string().regex(/^NRJ8N_F08_KEY_[A-Z0-9_]{1,64}$/),
	})
	.strict();
const Config = z
	.object({
		schemaVersion: z.literal(1),
		bindings: z.array(Binding).min(1).max(100),
	})
	.strict();
type RuntimeBinding = z.infer<typeof Binding> & { encryptionKey: string };

function unavailable() {
	return new ReplayDebuggerError(503, 'REPLAY_NATIVE_UNAVAILABLE', 'Native replay is unavailable.');
}
function denied() {
	return new ReplayDebuggerError(
		404,
		'REPLAY_SOURCE_NOT_FOUND',
		'Failed execution not found or unavailable.',
	);
}
const record = (v: unknown): v is Record<string, unknown> =>
	!!v && typeof v === 'object' && !Array.isArray(v);

@Service()
export class Nrj8nReplayHost {
	private stopped = true;
	private timer: ReturnType<typeof setTimeout> | undefined;
	private lastWarning = 0;

	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly instance: InstanceSettings,
		private readonly logger: Logger,
		private readonly redaction: ExecutionRedactionServiceProxy,
	) {}

	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}

	private bindings(): RuntimeBinding[] {
		try {
			const raw = process.env.NRJ8N_F08_AUTHORITY ?? '';
			if (Buffer.byteLength(raw, 'utf8') > 64 * 1024) throw unavailable();
			const config = Config.parse(JSON.parse(raw));
			const tenants = new Set<string>();
			const secrets = new Set<string>();
			return config.bindings.map((binding) => {
				const encryptionKey = process.env[binding.keyEnv]?.toLowerCase();
				if (
					!encryptionKey ||
					!/^[a-f0-9]{64}$/.test(encryptionKey) ||
					tenants.has(binding.tenantId) ||
					secrets.has(encryptionKey)
				)
					throw unavailable();
				tenants.add(binding.tenantId);
				secrets.add(encryptionKey);
				return { ...binding, encryptionKey };
			});
		} catch {
			throw unavailable();
		}
	}

	private async actor(p: Principal, manager: EntityManager) {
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

	async authorizeUser(p: Principal) {
		if (!this.ready) return false;
		return !!(await this.actor(p, this.source.manager));
	}

	/** Read bounded persisted failure data only after current native project and execution ACLs.
	 * Raw runtime state, credential grants, binary handles, workflow definition and editor session
	 * are never returned to the browser or stored in F08. Only the redacted result-data projection
	 * is eligible for the fixed interpreter; actual workflow re-execution is not supported here. */
	private async nativePayload(
		p: Principal,
		workflowId: string,
		executionId: string,
		manager: EntityManager,
	) {
		if (!/^[1-9][0-9]{0,9}$/.test(executionId) || Number(executionId) > 2147483647) throw denied();
		const actor = await this.actor(p, manager);
		if (
			!actor ||
			!(await manager.existsBy(SharedWorkflow, { projectId: p.tenantId, workflowId })) ||
			!(await userHasScopes(
				actor,
				['execution:read', 'workflow:update'],
				false,
				{ workflowId },
				manager,
			))
		)
			throw denied();
		const row = await manager
			.createQueryBuilder(ExecutionData, 'd')
			.innerJoin(ExecutionEntity, 'e', 'e.id = d.executionId')
			.select('d.data', 'data')
			.addSelect('d.workflowData', 'workflow')
			.addSelect('e.status', 'status')
			.addSelect('e.mode', 'mode')
			.where('e.id = :executionId AND e.workflowId = :workflowId', { executionId, workflowId })
			.andWhere('e.deletedAt IS NULL AND e.stoppedAt IS NOT NULL')
			.andWhere('e.status IN (:...statuses) AND e.storedAt = :storage', {
				statuses: ['error', 'crashed'],
				storage: 'db',
			})
			.andWhere('octet_length(d.data) <= :maxData', { maxData: Limits.payload })
			.andWhere('octet_length(CAST(d.workflowData AS text)) <= :maxWorkflow', {
				maxWorkflow: Limits.workflow,
			})
			.getRawOne<{
				data: string;
				workflow: unknown;
				status: 'error' | 'crashed';
				mode: WorkflowExecuteMode;
			}>();
		if (
			!row ||
			typeof row.data !== 'string' ||
			Buffer.byteLength(row.data, 'utf8') > Limits.payload
		)
			throw denied();
		try {
			const value: unknown = await parseFlatted(row.data);
			const workflow: unknown =
				typeof row.workflow === 'string' ? JSON.parse(row.workflow) : row.workflow;
			if (
				!record(value) ||
				!record(value.resultData) ||
				!record(workflow) ||
				!Array.isArray(workflow.nodes)
			)
				throw denied();
			// Bound the decoded graph before the native redaction service traverses it.
			if (Buffer.byteLength(canonicalReplayJson(value), 'utf8') > Limits.payload) throw denied();
			const protectedExecution = await this.redaction.processExecution(
				{
					id: executionId,
					workflowId,
					mode: row.mode,
					storedAt: 'db',
					data: value as unknown as RedactableExecution['data'],
					workflowData: workflow as unknown as RedactableExecution['workflowData'],
				},
				{ user: actor, redactExecutionData: true },
			);
			const data = { resultData: protectedExecution.data.resultData };
			if (
				!record(data.resultData) ||
				Buffer.byteLength(canonicalReplayJson(data), 'utf8') > Limits.payload
			)
				throw denied();
			return { data, digest: replayDigest(data), status: row.status };
		} catch {
			throw denied();
		}
	}

	context(tenantId: string, active: () => boolean = () => true, worker?: Principal) {
		if (!this.ready) throw unavailable();
		const binding = this.bindings().find((b) => b.tenantId === tenantId);
		if (!binding) throw unavailable();
		const source = this.source,
			rawConfig = process.env.NRJ8N_F08_AUTHORITY;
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
		let transaction: ReturnType<DataSource['createQueryRunner']> | undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.config.tablePrefix,
			createRunner: () => {
				transaction = source.createQueryRunner();
				return transaction;
			},
		});
		const manager = () => (transaction?.isTransactionActive ? transaction.manager : source.manager);
		const configurationCurrent = () =>
			active() &&
			process.env.NRJ8N_F08_AUTHORITY === rawConfig &&
			process.env[binding.keyEnv]?.toLowerCase() === binding.encryptionKey;
		const load = async (p: Principal, workflowId: string, executionId: string) => {
			if (!configurationCurrent() || p.tenantId !== tenantId) throw denied();
			return await this.nativePayload(p, workflowId, executionId, manager());
		};
		const authorize: ReplayAuthorizer = async (p, ref, action) => {
			if (
				ref.originalPayloadRef !== 'native-execution:' + ref.executionId ||
				(action === 'run' &&
					(!worker || p.actorId !== binding.workerActorId || p.actorId !== worker.actorId))
			)
				return false;
			try {
				const loaded = await load(p, ref.workflowId, ref.executionId);
				return loaded.digest === ref.originalPayloadDigest;
			} catch {
				return false;
			}
		};
		const loadPayload: ReplayPayloadLoader = async (scope) => {
			if (
				!worker ||
				scope.signal.aborted ||
				scope.tenantId !== tenantId ||
				scope.ref !== 'native-execution:' + scope.executionId
			)
				throw denied();
			const payload = await load(worker, scope.workflowId, scope.executionId);
			if (scope.signal.aborted || payload.digest !== scope.digest) throw denied();
			return payload.data;
		};
		return {
			db,
			coordinator,
			load,
			authorize,
			loadPayload,
			encryptionKey: binding.encryptionKey,
			repo: new PostgresBatch2FeatureRepository<ReplayDebuggerPayload>(
				db,
				'nrj8n_core_f08_state_f08',
			),
			rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 2 }),
		};
	}

	async dispatchConfigured(worker: Principal, active: () => boolean = () => true) {
		if (
			!active() ||
			!this.ready ||
			!this.bindings().some(
				(b) => b.tenantId === worker.tenantId && b.workerActorId === worker.actorId,
			) ||
			!(await this.actor(worker, this.source.manager))
		)
			return null;
		const ctx = this.context(worker.tenantId, active, worker);
		if (!(await ctx.rate.consume(worker.tenantId, 'f08:worker')).allowed || !active()) return null;
		return await dispatchReplayPreview(
			ctx.db,
			ctx.coordinator,
			worker,
			ctx.encryptionKey,
			ctx.authorize,
			ctx.loadPayload,
			runNativeReplayPreview,
		);
	}

	start() {
		if (!this.ready || !this.stopped || process.env.NRJ8N_F08_AUTO_TICK !== 'true') return;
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
			'NRJ8N replay worker held; inspect current source, authorization and configuration.',
		);
	}

	private async tick() {
		const active = () =>
			!this.stopped && this.instance.isLeader && process.env.NRJ8N_F08_AUTO_TICK === 'true';
		try {
			if (!active()) return;
			for (const binding of this.bindings()) {
				if (!active()) break;
				try {
					await this.dispatchConfigured(
						{ tenantId: binding.tenantId, actorId: binding.workerActorId },
						active,
					);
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
