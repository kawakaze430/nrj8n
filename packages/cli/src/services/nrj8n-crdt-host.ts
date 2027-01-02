import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	SharedWorkflow,
	WorkflowEntity,
	WorkflowRepository,
	type EntityManager,
	type OperationContext,
} from '@n8n/db';
import { Service } from '@n8n/di';
import {
	CrdtPresenceError,
	CrdtPresenceService,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	PostgresTenantRateLimiter,
	PostgresUsageLedgerRepository,
	createNrj8nQueryExecutor,
	qualifyNrj8nTable,
	type CrdtPrincipal,
	type SqlQueryExecutor,
} from 'n8n-core';
import { calculateWorkflowChecksum } from 'n8n-workflow';

import { CollaborationService } from '@/collaboration/collaboration.service';
import { userHasScopes } from '@/permissions.ee/check-access';
import { WorkflowService } from '@/workflows/workflow.service';
import { createWorkflowEntityFromPayload } from '@/workflows/workflow-entity-mapper';

import { deriveDeviceId, signDevice, verifyDevice, type DeviceScope } from './nrj8n-crdt-device';
import {
	resolvePositionOverrides,
	validPosition,
	type PositionNode,
} from './nrj8n-crdt-projection';

const denied = () =>
	new CrdtPresenceError(403, 'CRDT_ACCESS_DENIED', 'Workflow collaboration access denied.');
const unavailable = () =>
	new CrdtPresenceError(503, 'CRDT_UNAVAILABLE', 'Native collaboration unavailable.');
const conflict = (message: string) => new CrdtPresenceError(409, 'CRDT_CONFLICT', message);
type Session = Omit<DeviceScope, 'snapshotId'> & { workflowId: string };

function safeNodes(workflow: WorkflowEntity): PositionNode[] {
	if (!Array.isArray(workflow.nodes) || workflow.nodes.length > 1000)
		throw conflict('Workflow exceeds the collaboration projection limit.');
	const seen = new Set<string>();
	return workflow.nodes.map((n) => {
		if (!n.id || seen.has(n.id) || !validPosition(n.position))
			throw conflict('Workflow node identity or position is invalid.');
		seen.add(n.id);
		return { id: n.id, position: [n.position[0], n.position[1]] };
	});
}

@Service()
export class Nrj8nCrdtHost {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly workflows: WorkflowRepository,
		private readonly workflowService: WorkflowService,
		private readonly collaboration: CollaborationService,
		private readonly logger: Logger,
	) {}

	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}

	private async scope(s: Session, write: boolean, manager: EntityManager) {
		const actor = await manager.findOne(Person, {
			where: { id: s.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (!actor || actor.isPending || actor.sessionGeneration !== s.sessionGeneration) return null;
		const relation = await manager.findOne(ProjectRelation, {
			where: { projectId: s.tenantId, userId: s.actorId },
			relations: { role: true },
		});
		if (
			!relation ||
			!(await userHasScopes(actor, ['project:read'], false, { projectId: s.tenantId }, manager))
		)
			return null;
		const share = await manager.findOneBy(SharedWorkflow, {
			projectId: s.tenantId,
			workflowId: s.workflowId,
		});
		const scope = write ? 'workflow:update' : 'workflow:read';
		if (
			!share ||
			!(await userHasScopes(actor, [scope], false, { projectId: s.tenantId }, manager)) ||
			!(await userHasScopes(actor, [scope], false, { workflowId: s.workflowId }, manager))
		)
			return null;
		const workflow = await manager.findOneBy(WorkflowEntity, { id: s.workflowId });
		if (!workflow || (write && workflow.isArchived)) return null;
		return { actor, workflow };
	}

	context(s: Session) {
		if (!this.ready) throw unavailable();
		const keyHex = process.env.NRJ8N_F22_DEVICE_KEY;
		if (!keyHex || !/^[a-f0-9]{64}$/.test(keyHex)) throw unavailable();
		const key = Buffer.from(keyHex, 'hex'),
			source = this.source;
		const activeKey = () => keyHex === process.env.NRJ8N_F22_DEVICE_KEY;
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
		let tx:
			| {
					manager: EntityManager;
					ctx: OperationContext;
					db: SqlQueryExecutor;
					afterCommit: Array<() => Promise<void>>;
			  }
			| undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			runInTransaction: async <T>(work: (db: SqlQueryExecutor) => Promise<T>) => {
				const notifications: Array<() => Promise<void>> = [];
				const result = await this.workflows.runInTransaction({}, async (manager, ctx) => {
					const runner = manager.queryRunner;
					if (!ctx.trx || !runner?.isTransactionActive) throw unavailable();
					const transactionDb = createNrj8nQueryExecutor(runner, this.config.tablePrefix);
					tx = { manager, ctx, db: transactionDb, afterCommit: notifications };
					try {
						return await work(transactionDb);
					} finally {
						tx = undefined;
					}
				});
				for (const notify of notifications) {
					try {
						await notify();
					} catch {
						this.logger.warn('NRJ8N collaboration draft committed; native notification failed.');
					}
				}
				return result;
			},
		});
		const auth = async (p: CrdtPrincipal, write: boolean) => {
			if (!activeKey() || p.tenantId !== s.tenantId || p.actorId !== s.actorId) return null;
			return await this.scope(s, write, tx?.manager ?? source.manager);
		};
		const principal = (clientId = 'reader'): CrdtPrincipal => ({
			tenantId: s.tenantId,
			actorId: s.actorId,
			clientId,
		});
		const service = new CrdtPresenceService(
			db,
			coordinator,
			async (p, doc, action, nodeId, field) => {
				if (doc !== s.workflowId) return false;
				const scoped = await auth(p, ['create', 'edit', 'manage'].includes(action));
				if (!scoped) return false;
				if (nodeId !== undefined && !scoped.workflow.nodes.some((n) => n.id === nodeId))
					return false;
				return action !== 'edit' || (nodeId !== undefined && field === 'position');
			},
			async (p, doc, op) =>
				doc === s.workflowId &&
				!!(await auth(p, true)) &&
				op.field === 'position' &&
				(op.kind === 'delete' ? op.value === null : validPosition(op.value)),
		);
		const deviceScope = (snapshotId: string): DeviceScope => ({
			tenantId: s.tenantId,
			actorId: s.actorId,
			sessionGeneration: s.sessionGeneration,
			snapshotId,
		});
		const requireDevice = (snapshotId: string, token: string) => {
			const claim = verifyDevice(key, deviceScope(snapshotId), token);
			if (!activeKey() || !claim) throw denied();
			return principal(claim.clientId);
		};
		const requireSnapshot = async (p: CrdtPrincipal, id: string) => {
			const snapshot = await service.getById(p, id);
			if (!snapshot || snapshot.documentId !== s.workflowId) throw denied();
			return snapshot;
		};
		return {
			service,
			principal: principal(),
			rate: new PostgresTenantRateLimiter(db, { capacity: 80, refillPerSecond: 8 }),
			authorize: async () => !!(await auth(principal(), false)),
			baseline: async () => {
				const scoped = await auth(principal(), false);
				if (!scoped) throw denied();
				return {
					workflowId: s.workflowId,
					versionId: scoped.workflow.versionId,
					checksum: await calculateWorkflowChecksum(scoped.workflow),
					nodes: safeNodes(scoped.workflow),
				};
			},
			join: async (snapshotId: string, idempotencyKey: string, previousToken?: string) => {
				const initial = principal();
				await requireSnapshot(initial, snapshotId);
				const scope = deviceScope(snapshotId);
				const clientId = previousToken
					? requireDevice(snapshotId, previousToken).clientId
					: deriveDeviceId(key, scope, idempotencyKey);
				const scopedJoinKey =
					'f22-join:' + clientId + ':' + deriveDeviceId(key, scope, idempotencyKey);
				const result = await service.join(principal(clientId), snapshotId, scopedJoinKey);
				if (!result || !(await auth(initial, false))) throw denied();
				return {
					...result.result,
					deviceToken: signDevice(key, scope, clientId),
					deduplicated: result.deduplicated,
				};
			},
			requireDevice,
			requireSnapshot,
			save: async (
				p: CrdtPrincipal,
				snapshotId: string,
				idempotencyKey: string,
				version: number,
				expectedChecksum: string,
			) => {
				if (!(await auth(p, true))) throw denied();
				const started = performance.now();
				return await coordinator.execute(
					{
						tenantId: p.tenantId,
						actorId: p.actorId,
						operation: 'f22.native-draft-save',
						idempotencyKey,
						request: { snapshotId, clientId: p.clientId, version, expectedChecksum },
					},
					async (transactionDb) => {
						const active = tx;
						if (!active || active.db !== transactionDb || !active.ctx.trx) throw unavailable();
						const table = qualifyNrj8nTable(transactionDb, 'nrj8n_collab_crdt_snapshots_f22');
						const lock = await transactionDb.query(
							`SELECT id FROM ${table} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
							[p.tenantId, snapshotId],
						);
						if (lock.rowCount !== 1) throw denied();
						const snapshot = await requireSnapshot(p, snapshotId);
						if (snapshot.version !== version || snapshot.status !== 'active')
							throw conflict('Collaboration document changed or is read-only.');
						// Reject unresolved causal conflicts before consulting any native write-lock provider.
						if (snapshot.state.registers.some((register) => register.values.length !== 1))
							throw conflict('Resolve conflicts or missing nodes before saving the native draft.');
						const members = qualifyNrj8nTable(transactionDb, 'nrj8n_collab_clients_f22');
						const registered = await transactionDb.query(
							`SELECT client_id FROM ${members} WHERE tenant_id=$1 AND snapshot_id=$2 AND client_id=$3 AND actor_id=$4`,
							[p.tenantId, snapshotId, p.clientId, p.actorId],
						);
						if (registered.rowCount !== 1) throw denied();
						await this.collaboration.ensureWorkflowEditable(s.workflowId);
						// Serialize against native writes and compare the actual workflow content checksum.
						const locked = await active.manager.findOne(WorkflowEntity, {
							where: { id: s.workflowId },
							lock: { mode: 'pessimistic_write' },
						});
						const scoped = await auth(p, true);
						if (
							!locked ||
							!scoped ||
							(await calculateWorkflowChecksum(locked)) !== expectedChecksum
						)
							throw conflict('Native workflow changed. Refresh the baseline before saving.');
						let edits: PositionNode[];
						try {
							edits = resolvePositionOverrides(snapshot.state, safeNodes(locked));
						} catch (error) {
							throw conflict(
								error instanceof Error ? error.message : 'Conflicting collaboration edits.',
							);
						}
						if (!edits.length) throw conflict('No unapplied position edits.');
						const positions = new Map(edits.map((e) => [e.id, e.position]));
						const nodes = locked.nodes.map((n) =>
							positions.has(n.id) ? { ...n, position: positions.get(n.id)! } : n,
						);
						const update = createWorkflowEntityFromPayload({ nodes });
						const prepared = await this.workflowService.prepareUpdate(
							scoped.actor,
							update,
							s.workflowId,
							{ expectedChecksum, readOnlyNodeEdits: 'reject', forceSave: false },
						);
						if (prepared.previousWorkflow.versionId !== locked.versionId || !(await auth(p, true)))
							throw conflict('Native workflow or permissions changed.');
						await this.collaboration.ensureWorkflowEditable(s.workflowId);
						const saved = await this.workflowService.savePreparedUpdate(prepared, active.ctx, {
							propagateVersionHistoryErrors: true,
						});
						// Native hooks/normalization must not turn a layout edit into an executable content change.
						const beforePositions = new Map(locked.nodes.map((n) => [n.id, n.position]));
						const reversedLayout = {
							...saved,
							nodes: saved.nodes.map((n) => ({
								...n,
								position: beforePositions.get(n.id) ?? n.position,
							})),
						};
						if (
							(await calculateWorkflowChecksum(reversedLayout)) !== expectedChecksum ||
							saved.activeVersionId !== locked.activeVersionId ||
							JSON.stringify(saved.staticData) !== JSON.stringify(locked.staticData) ||
							saved.versionId === locked.versionId ||
							edits.some(
								(e) =>
									!saved.nodes.some(
										(n) =>
											n.id === e.id &&
											n.position[0] === e.position[0] &&
											n.position[1] === e.position[1],
									),
							)
						)
							throw conflict('Native validation changed content beyond the approved layout edits.');
						const receipt = {
							snapshotId,
							version,
							stateDigest: snapshot.stateDigest,
							workflowId: s.workflowId,
							nativeVersionId: saved.versionId,
							nativeChecksum: await calculateWorkflowChecksum(saved),
							positionsApplied: edits.length,
						};
						await new PostgresUsageLedgerRepository(transactionDb).append({
							...p,
							featureId: 'R03-F22',
							entityId: snapshotId,
							action: 'crdt_native_draft_saved',
							latencyMs: Math.max(0, Math.round(performance.now() - started)),
						});
						await new PostgresNrj8nOutbox(transactionDb).enqueue({
							tenantId: p.tenantId,
							eventKey: 'f22-draft:' + snapshotId + ':' + saved.versionId,
							topic: 'com.kestrel.r03.f22.native_draft_saved.v1',
							payload: receipt,
						});
						active.afterCommit.push(async () => {
							await this.workflowService.finishUpdate(prepared, saved);
							await this.collaboration.broadcastWorkflowUpdate(s.workflowId, p.actorId);
						});
						return receipt;
					},
				);
			},
		};
	}
}
