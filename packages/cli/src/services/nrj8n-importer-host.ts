import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	WorkflowRepository,
	type EntityManager,
	type OperationContext,
} from '@n8n/db';
import { Service } from '@n8n/di';
import { createHash } from 'node:crypto';
import {
	ImporterTemplateError,
	ImporterTemplateService,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	canonicalNrj8nJson,
	createNrj8nQueryExecutor,
	type ImporterAuthority,
	type SqlQueryExecutor,
} from 'n8n-core';

import { NodeTypes } from '@/node-types';
import { userHasScopes } from '@/permissions.ee/check-access';
import { WorkflowCreationService } from '@/workflows/workflow-creation.service';

type Principal = { tenantId: string; actorId: string };
const unavailable = () =>
	new ImporterTemplateError(503, 'IMPORT_UNAVAILABLE', 'Native importer unavailable.');
const denied = () =>
	new ImporterTemplateError(403, 'IMPORT_ACCESS_DENIED', 'Import workspace access denied.');
const mismatch = () =>
	new ImporterTemplateError(
		409,
		'IMPORT_DRAFT_MISMATCH',
		'Native draft changed or is not disabled.',
	);
const mainPort = (port: unknown) =>
	port === 'main' || (!!port && typeof port === 'object' && 'type' in port && port.type === 'main');
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
@Service()
export class Nrj8nImporterHost {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly workflows: WorkflowRepository,
		private readonly nodes: NodeTypes,
		private readonly creation: WorkflowCreationService,
		private readonly logger: Logger,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	private async member(p: Principal, write: boolean, manager: EntityManager) {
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
		return (await userHasScopes(
			actor,
			[write ? 'workflow:create' : 'project:read'],
			false,
			{ projectId: p.tenantId },
			manager,
		))
			? actor
			: null;
	}
	async authorizeUser(p: Principal) {
		return this.ready && !!(await this.member(p, false, this.source.manager));
	}
	context(tenant: string) {
		if (!this.ready) throw unavailable();
		const raw = process.env.NRJ8N_F19_IMPORT_HMAC_KEY;
		if (!raw || !/^[a-f0-9]{64}$/.test(raw)) throw unavailable();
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
				this.config.tablePrefix,
			);
		let active:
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
					active = { manager, ctx, db: transactionDb, afterCommit: notifications };
					try {
						return await work(transactionDb);
					} finally {
						active = undefined;
					}
				});
				// All native notification/hook callbacks run after the outer commit only.
				// Durable import evidence is already available even if a notification fails.
				for (const notify of notifications) {
					try {
						await notify();
					} catch {
						this.logger.warn('NRJ8N imported workflow committed; post-create notification failed.');
					}
				}
				return result;
			},
		});
		const actor = async (p: Principal, w: string, write: boolean) => {
			if (p.tenantId !== tenant || w !== tenant || raw !== process.env.NRJ8N_F19_IMPORT_HMAC_KEY)
				return null;
			return await this.member(p, write, active?.manager ?? source.manager);
		};
		const authority: ImporterAuthority = {
			authorize: async (p, w, a) => !!(await actor(p, w, a !== 'read')),
			resolveNodeVersions: async (p, w, types) => {
				if (!(await actor(p, w, true))) throw denied();
				const known = this.nodes.getKnownTypes(),
					versions: Record<string, number> = {};
				for (const type of types) {
					if (!Object.hasOwn(known, type))
						throw new ImporterTemplateError(
							409,
							'IMPORT_NODE_UNAVAILABLE',
							'Required native node unavailable.',
						);
					const supported = this.nodes
						.getSupportedVersions(type)
						?.filter((v) => Number.isFinite(v) && v >= 1 && v <= 100);
					if (!supported?.length)
						throw new ImporterTemplateError(
							409,
							'IMPORT_NODE_UNAVAILABLE',
							'Required native node version unavailable.',
						);
					versions[type] = Math.max(...supported);
				}
				return versions;
			},
			createDisabledDraft: async (transactionDb, p, w, draft, digest) => {
				const tx = active,
					user = await actor(p, w, true);
				if (
					!tx ||
					!user ||
					tx.db !== transactionDb ||
					!tx.ctx.trx ||
					!tx.manager.queryRunner?.isTransactionActive
				)
					throw denied();
				if (hash(draft) !== digest || !Object.is(draft.active, false) || draft.nodes.length < 1)
					throw mismatch();
				const byName = new Map(draft.nodes.map((n) => [n.name, n]));
				for (const [from, channels] of Object.entries(draft.connections)) {
					const sourceNode = byName.get(from);
					if (!sourceNode) throw mismatch();
					const sourceType = this.nodes.getByNameAndVersion(
						sourceNode.type,
						sourceNode.typeVersion,
					);
					for (const [port, edges] of channels.main.entries()) {
						if (
							edges.length &&
							(!Array.isArray(sourceType.description.outputs) ||
								port >= sourceType.description.outputs.length ||
								!mainPort(sourceType.description.outputs[port]))
						)
							throw new ImporterTemplateError(
								409,
								'IMPORT_PORT_UNSUPPORTED',
								'Resolve unsupported native output ports.',
							);
						for (const edge of edges) {
							const target = byName.get(edge.node);
							if (!target) throw mismatch();
							const targetType = this.nodes.getByNameAndVersion(target.type, target.typeVersion);
							if (
								!Array.isArray(targetType.description.inputs) ||
								edge.index >= targetType.description.inputs.length ||
								!mainPort(targetType.description.inputs[edge.index])
							)
								throw new ImporterTemplateError(
									409,
									'IMPORT_PORT_UNSUPPORTED',
									'Resolve unsupported native input ports.',
								);
						}
					}
				}
				const workflow = this.workflows.create({
					name: draft.name,
					// oxlint-disable-next-line typescript/no-deprecated -- Create an unpublished workflow using native defaults.
					active: false,
					activeVersionId: null,
					isArchived: false,
					settings: { callerPolicy: 'none', availableInMCP: false },
					nodeGroups: [],
					nodes: draft.nodes.map((n) => ({
						...n,
						position: [n.position[0], n.position[1]] as [number, number],
					})),
					connections: draft.connections,
				});
				const saved = await this.creation.createWorkflow(
					user,
					workflow,
					{ projectId: w, deferAfterCommit: (notify) => tx.afterCommit.push(notify) },
					tx.ctx,
				);
				// Verify native security/validation hooks did not turn a topology-only draft into a configured workflow.
				if (
					saved.activeVersionId !== null ||
					saved.isArchived ||
					saved.settings?.availableInMCP !== false ||
					saved.settings?.callerPolicy !== 'none' ||
					saved.name !== draft.name ||
					saved.nodes.some(
						(n) =>
							Object.keys(n.credentials ?? {}).length > 0 ||
							Object.keys(n.parameters ?? {}).length > 0,
					) ||
					(saved.pinData && Object.keys(saved.pinData).length > 0)
				)
					throw mismatch();
				const normalized = {
					name: saved.name,
					active: false,
					nodes: saved.nodes.map((n) => ({
						id: n.id,
						name: n.name,
						type: n.type,
						typeVersion: n.typeVersion,
						disabled: !!n.disabled,
						position: n.position,
						parameters: n.parameters,
					})),
					connections: saved.connections,
				};
				if (hash(normalized) !== digest) throw mismatch();
				return { workflowId: saved.id, active: false, draftDigest: digest };
			},
		};
		return {
			service: new ImporterTemplateService(db, coordinator, authority, Buffer.from(raw, 'hex')),
			rate: new PostgresTenantRateLimiter(db, { capacity: 20, refillPerSecond: 1 }),
		};
	}
}
