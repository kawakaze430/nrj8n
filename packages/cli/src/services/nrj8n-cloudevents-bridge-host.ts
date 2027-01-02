import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	ExecutionRepository,
	Person,
	ProjectRelation,
	SharedWorkflow,
	WorkflowRepository,
	type EntityManager,
} from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	CloudEventsBridgeError,
	CloudEventsBridgeService,
	ConfiguredF13Source,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresBatch3FeatureRepository,
	PostgresTenantRateLimiter,
	PostgresUsageLedgerRepository,
	createNrj8nQueryExecutor,
	createCloudEventsBridgeRule,
	enqueueCloudEventsBridgeEvent,
	dispatchBridgeEvent,
	listBridgeDispatchReceipts,
	type BridgeDispatchAuthority,
	type BridgeHandoffRequest,
	type BridgePrincipal,
	type CloudEventsBridgePayload,
	CreateBridgeRuleSchema,
	UpdateBridgeRuleSchema,
	assertBridgeRuleIntegrity,
	matchesBridgeFilter,
} from 'n8n-core';

import { DuplicateExecutionError } from '@/errors/duplicate-execution.error';
import { userHasScopes } from '@/permissions.ee/check-access';
import * as WorkflowExecuteAdditionalData from '@/workflow-execute-additional-data';
import { TriggerExecutionContextFactory } from '@/workflows/triggers/trigger-execution-context.factory';
import { WorkflowExecutionService } from '@/workflows/workflow-execution.service';

const unavailable = () =>
	new CloudEventsBridgeError(503, 'BRIDGE_NATIVE_UNAVAILABLE', 'Native bridge unavailable.');
const denied = () =>
	new CloudEventsBridgeError(403, 'WORKFLOW_TARGET_FORBIDDEN', 'Workflow target not authorized.');
const dedupKey = (request: BridgeHandoffRequest) => 'nrj8n-f13:' + request.operationId;

@Service()
export class Nrj8nCloudEventsBridgeHost {
	private stopped = true;
	private timer: ReturnType<typeof setTimeout> | undefined;
	private lastWarning = 0;
	constructor(
		private readonly source: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly instance: InstanceSettings,
		private readonly logger: Logger,
		private readonly executions: ExecutionRepository,
		private readonly workflows: WorkflowRepository,
		private readonly triggerFactory: TriggerExecutionContextFactory,
		private readonly executionService: WorkflowExecutionService,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	private authority() {
		try {
			return new ConfiguredF13Source(
				process.env.NRJ8N_F13_AUTHORITY ?? '',
				(name) => process.env[name],
			);
		} catch {
			throw unavailable();
		}
	}
	private async member(p: BridgePrincipal, manager: EntityManager) {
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
	async authorizeUser(p: BridgePrincipal) {
		if (!this.ready) return false;
		const actor = await this.member(p, this.source.manager);
		return (
			!!actor && (await userHasScopes(actor, ['project:read'], false, { projectId: p.tenantId }))
		);
	}
	context(tenant: string, active: () => boolean = () => true, worker?: BridgePrincipal) {
		if (!this.ready) throw unavailable();
		const source = this.source,
			raw = process.env.NRJ8N_F13_AUTHORITY,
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
		const authorize = async (
			p: BridgePrincipal,
			workflowId: string,
			action: 'read' | 'manage' | 'ingress' | 'worker',
		) => {
			if (
				!active() ||
				p.tenantId !== tenant ||
				raw !== process.env.NRJ8N_F13_AUTHORITY ||
				!authority.allowed(p, workflowId, action === 'worker')
			)
				return false;
			if (
				action === 'worker' &&
				(!worker || p.actorId !== worker.actorId || worker.tenantId !== tenant)
			)
				return false;
			const actor = await this.member(p, manager());
			if (
				!actor ||
				!(await manager().existsBy(SharedWorkflow, {
					projectId: tenant,
					workflowId,
					role: 'workflow:owner',
				}))
			)
				return false;
			if (
				action === 'manage' &&
				!(await userHasScopes(
					actor,
					['project:manageMembers'],
					false,
					{ projectId: tenant },
					manager(),
				))
			)
				return false;
			return await userHasScopes(
				actor,
				[
					action === 'read'
						? 'workflow:read'
						: action === 'manage'
							? 'workflow:update'
							: 'workflow:execute',
				],
				false,
				{ workflowId },
				manager(),
			);
		};
		const repo = new PostgresBatch3FeatureRepository<CloudEventsBridgePayload>(
				db,
				'nrj8n_cloudevents_bridge_f13',
			),
			ruleService = new CloudEventsBridgeService(repo, new PostgresUsageLedgerRepository(db));
		const getRule = async (
			p: BridgePrincipal,
			id: string,
			action: 'read' | 'manage' | 'ingress',
		) => {
			const row = await repo.findById(tenant, id);
			if (!row)
				throw new CloudEventsBridgeError(404, 'BRIDGE_RULE_NOT_FOUND', 'Bridge rule not found.');
			assertBridgeRuleIntegrity(row);
			if (!(await authorize(p, row.payload.targetWorkflowId, action))) throw denied();
			return row;
		};
		const createRule = async (p: BridgePrincipal, key: string, value: unknown) => {
			const input = CreateBridgeRuleSchema.parse(value);
			if (
				!(await authorize(p, input.targetWorkflowId, 'manage')) ||
				!authority.eventTypeAllowed(p, input.targetWorkflowId, input.sourceEventType)
			)
				throw denied();
			return await createCloudEventsBridgeRule(
				coordinator,
				p,
				key,
				input,
				async (_db, t, w) => t === tenant && (await authorize(p, w, 'manage')),
			);
		};
		const updateRule = async (p: BridgePrincipal, id: string, key: string, value: unknown) => {
			const row = await getRule(p, id, 'manage'),
				input = UpdateBridgeRuleSchema.parse(value);
			return await coordinator.execute(
				{
					...p,
					operation: 'nrj8n.bridge.update',
					idempotencyKey: key,
					request: { id, ...input, maxRetries: input.maxRetries ?? null },
				},
				async (transaction) => {
					if (!(await authorize(p, row.payload.targetWorkflowId, 'manage'))) throw denied();
					const service = new CloudEventsBridgeService(
						new PostgresBatch3FeatureRepository<CloudEventsBridgePayload>(
							transaction,
							'nrj8n_cloudevents_bridge_f13',
						),
						new PostgresUsageLedgerRepository(transaction),
					);
					const updated = await service.update(p, id, input);
					return { ruleId: updated.id, version: updated.version, status: updated.status };
				},
			);
		};
		const ingest = async (p: BridgePrincipal, id: string, ref: string) => {
			const rule = await getRule(p, id, 'ingress'),
				event = await authority.readEvent(
					p,
					rule.payload.targetWorkflowId,
					rule.payload.sourceEventType,
					ref,
				);
			return await enqueueCloudEventsBridgeEvent(
				coordinator,
				p,
				id,
				event,
				async (_db, t, w) => t === tenant && (await authorize(p, w, 'ingress')),
			);
		};
		const lookup: BridgeDispatchAuthority['lookup'] = async (w, request) => {
			if (!(await authorize(w, request.workflowId, 'worker')) || request.tenantId !== tenant)
				throw denied();
			const row = await this.executions.findOne({
				where: { deduplicationKey: dedupKey(request) },
				select: ['id', 'workflowId', 'deduplicationKey'],
			});
			if (!row) return null;
			if (row.workflowId !== request.workflowId)
				throw new CloudEventsBridgeError(
					409,
					'BRIDGE_HANDOFF_SCOPE',
					'Native execution scope inconsistent.',
				);
			return {
				tenantId: tenant,
				workflowId: request.workflowId,
				operationId: request.operationId,
				executionId: row.id,
			};
		};
		const native: BridgeDispatchAuthority = {
			workerAllowed: async (p, w) => await authorize(p, w, 'worker'),
			actorAllowed: async (p, w) => await authorize(p, w, 'ingress'),
			lookup,
			submit: async (w, request) => {
				const actor = { tenantId: tenant, actorId: request.actorId },
					target = authority.target(tenant, request.workflowId);
				if (
					request.tenantId !== tenant ||
					!target ||
					!(await authorize(w, request.workflowId, 'worker')) ||
					!(await authorize(actor, request.workflowId, 'ingress')) ||
					!target.eventTypes.includes(request.event.type) ||
					!target.eventSources.includes(request.event.source)
				)
					throw denied();
				const existing = await lookup(w, request);
				if (existing) return existing;
				if (!(await this.workflows.isActive(request.workflowId))) throw unavailable();
				const workflow = await this.triggerFactory.findPublishedWorkflowData(request.workflowId, {
					bypassCache: true,
				});
				// Current upstream v2 path does not persist the native unique dedup key.
				if (
					!workflow ||
					workflow.id !== request.workflowId ||
					workflow.versionId !== target.versionId ||
					workflow.settings?.engineType === 'v2'
				)
					throw unavailable();
				const node = workflow.nodes.find(
					(n) =>
						n.id === target.nodeId &&
						!n.disabled &&
						n.type === 'n8n-nodes-base.executeWorkflowTrigger',
				);
				if (!node) throw unavailable();
				const additionalData = await WorkflowExecuteAdditionalData.getBase({
					workflowId: request.workflowId,
					workflowSettings: workflow.settings,
					userId: actor.actorId,
				});
				if (
					!(await authorize(w, request.workflowId, 'worker')) ||
					!(await authorize(actor, request.workflowId, 'ingress')) ||
					!(await this.workflows.isActive(request.workflowId))
				)
					throw denied();
				const current = await this.triggerFactory.findPublishedWorkflowData(request.workflowId, {
					bypassCache: true,
				});
				if (
					!current ||
					current.versionId !== target.versionId ||
					current.id !== request.workflowId ||
					current.settings?.engineType === 'v2'
				)
					throw unavailable();
				const rule = await repo.findById(tenant, request.ruleId);
				if (!rule) throw denied();
				assertBridgeRuleIntegrity(rule);
				if (
					!['active', 'draining'].includes(rule.status) ||
					rule.payload.targetWorkflowId !== request.workflowId ||
					rule.payload.sourceEventType !== request.event.type ||
					!matchesBridgeFilter(request.event.data, rule.payload.filterExpression)
				)
					throw denied();
				try {
					await this.executionService.runWorkflow(
						workflow,
						node,
						[[{ json: { cloudEvent: request.event } }]],
						additionalData,
						'trigger',
						undefined,
						dedupKey(request),
					);
				} catch (error) {
					if (!(error instanceof DuplicateExecutionError)) throw error;
				}
				const acknowledged = await lookup(w, request);
				if (!acknowledged) throw unavailable();
				return acknowledged;
			},
		};
		return {
			repo,
			ruleService,
			getRule,
			createRule,
			updateRule,
			ingest,
			authorize,
			receipts: async (ruleId: string, limit: number, offset: number) =>
				await listBridgeDispatchReceipts(db, tenant, ruleId, limit, offset),
			rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 2 }),
			dispatch: async (p: BridgePrincipal) => await dispatchBridgeEvent(db, coordinator, p, native),
		};
	}
	async dispatchConfigured(
		worker: BridgePrincipal,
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
		if (!(await ctx.rate.consume(worker.tenantId, 'f13:worker')).allowed) return [];
		const results: unknown[] = [];
		for (let count = 0; count < 5 && active(); count++) {
			try {
				const result = await ctx.dispatch(worker);
				if (!result) break;
				results.push(result);
			} catch {
				this.warn();
				break;
			}
		}
		return results;
	}
	start() {
		if (!this.ready || !this.stopped || process.env.NRJ8N_F13_AUTO_TICK !== 'true') return;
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
		this.logger.warn('NRJ8N CloudEvents bridge worker held; inspect native target and receipt.');
	}
	private async tick() {
		const active = () =>
			!this.stopped && this.instance.isLeader && process.env.NRJ8N_F13_AUTO_TICK === 'true';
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
