import { randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch16FeatureRepository } from '../db/batch16-postgres-repository';
import { sameMeshAuthorization, matchesMeshReceipt } from './r03-f76-mesh-scope';

export const FEDERATED_MESH_EVENT_TYPE =
	'com.kestrel.r03.cross_workspace_federated_workflow_mesh.v1';
const TOPIC = 'nrj8n.mesh.rollout';
const BILLING_TOPIC = 'nrj8n.mesh.billing-intent';
const Ref = z
	.string()
	.min(1)
	.max(128)
	.regex(/^[A-Za-z0-9_.:-]+$/);
const Version = z
	.string()
	.max(64)
	.regex(/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
export interface MeshPrincipal {
	tenantId: string;
	actorId: string;
}
export class FederatedMeshError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'FederatedMeshError';
	}
}
export const CreateFederatedMeshSchema = z
	.object({
		agencyId: Ref,
		templateSlug: Ref,
		templateVersion: Version,
		expectedTemplateDigest: Digest,
		targetWorkspaceIds: z.array(Ref).min(1).max(200),
		billingPassThroughEnabled: z.boolean().default(false),
	})
	.strict();
export const UpdateFederatedMeshSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('archive') })
	.strict();
export type CreateFederatedMeshInput = z.infer<typeof CreateFederatedMeshSchema>;
export type UpdateFederatedMeshInput = z.infer<typeof UpdateFederatedMeshSchema>;
const TemplateSchema = z
	.object({
		agencyId: Ref,
		ownerTenantId: Ref,
		slug: Ref,
		version: Version,
		artifactRef: Ref,
		artifactDigest: Digest,
		policyDigest: Digest,
	})
	.strict();
const GrantSchema = z
	.object({
		workspaceId: Ref,
		targetTenantId: Ref,
		grantId: Ref,
		grantVersion: Ref,
		expectedCurrentVersion: Version.nullable(),
		expectedCurrentDigest: Digest.nullable(),
		billingAgreementRef: Ref.nullable(),
	})
	.strict()
	.superRefine((row, context) => {
		if ((row.expectedCurrentVersion === null) !== (row.expectedCurrentDigest === null))
			context.addIssue({
				code: 'custom',
				message: 'Current target version and digest must match.',
			});
	});
export type MeshTemplate = z.infer<typeof TemplateSchema>;
export type MeshGrant = z.infer<typeof GrantSchema>;
/** Real F37/R22 authorization and F05/F66 versioned, policy-approved artifact.
 * No client-provided isolation, billing-price or completion claims. */
export interface MeshAuthority {
	authorizeAgency(
		principal: MeshPrincipal,
		agencyId: string,
		action: 'rollout' | 'read' | 'archive' | 'dispatch',
	): Promise<boolean>;
	resolveTemplate(
		principal: MeshPrincipal,
		agencyId: string,
		slug: string,
		version: string,
	): Promise<unknown>;
	resolveTargets(
		principal: MeshPrincipal,
		agencyId: string,
		template: MeshTemplate,
		workspaceIds: readonly string[],
	): Promise<unknown>;
}
export interface FederatedMeshPayload {
	agencyId: string;
	createdBy: string;
	template: MeshTemplate;
	targetWorkspaceIds: readonly string[];
	targetCount: number;
	syncedWorkspaceCount: number;
	billingPassThroughEnabled: boolean;
	requestDigest: string;
	targetPlanDigest: string;
	meshStatus: 'rolling_out' | 'degraded' | 'synced' | 'archived';
	startedAt: string;
	completedLatencyMs: number | null;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}
type MeshRow = FeatureStateRow<FederatedMeshPayload>;
interface TargetRow extends Record<string, unknown> {
	id: string;
	mesh_id: string;
	target_tenant_id: string;
	workspace_id: string;
	grant_id: string;
	grant_version: string;
	expected_current_version: string | null;
	expected_current_digest: string | null;
	billing_agreement_ref: string | null;
	status: 'queued' | 'synced';
	attempts: number;
	template_slug: string;
}
function repoFor(db: SqlQueryExecutor) {
	return new PostgresBatch16FeatureRepository<FederatedMeshPayload>(db, 'nrj8n_federated_mesh_f76');
}
function table(db: SqlQueryExecutor, name: string) {
	return qualifyNrj8nTable(db, name);
}
function normalize(raw: CreateFederatedMeshInput) {
	const input = CreateFederatedMeshSchema.parse(raw);
	if (new Set(input.targetWorkspaceIds).size !== input.targetWorkspaceIds.length)
		throw new FederatedMeshError(400, 'DUPLICATE_TARGET_WORKSPACE', 'Duplicate workspace targets.');
	return { ...input, targetWorkspaceIds: [...input.targetWorkspaceIds].sort() };
}
function requirePrincipal(principal: MeshPrincipal) {
	for (const value of [principal.tenantId, principal.actorId])
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			value.includes('\0') ||
			Buffer.byteLength(value, 'utf8') > 255
		)
			throw new FederatedMeshError(400, 'INVALID_SCOPE', 'Invalid agency principal.');
}
async function getTemplate(
	principal: MeshPrincipal,
	input: CreateFederatedMeshInput,
	authority: MeshAuthority,
) {
	const template = TemplateSchema.parse(
		await authority.resolveTemplate(
			principal,
			input.agencyId,
			input.templateSlug,
			input.templateVersion,
		),
	);
	if (
		template.agencyId !== input.agencyId ||
		template.ownerTenantId !== principal.tenantId ||
		template.slug !== input.templateSlug ||
		template.version !== input.templateVersion ||
		template.artifactDigest !== input.expectedTemplateDigest
	)
		throw new FederatedMeshError(
			403,
			'MESH_TEMPLATE_SCOPE_MISMATCH',
			'Verified template artifact or tenant mismatch.',
		);
	return template;
}
async function getTargets(
	principal: MeshPrincipal,
	agencyId: string,
	template: MeshTemplate,
	ids: readonly string[],
	billing: boolean,
	authority: MeshAuthority,
) {
	const parsed = z
		.array(GrantSchema)
		.min(1)
		.max(200)
		.safeParse(await authority.resolveTargets(principal, agencyId, template, ids));
	if (!parsed.success)
		throw new FederatedMeshError(403, 'MESH_TARGET_DENIED', 'Target authorization invalid.');
	const rows = parsed.data;
	const byId = new Map(rows.map((row) => [row.workspaceId, row]));
	if (byId.size !== rows.length || rows.length !== ids.length)
		throw new FederatedMeshError(
			403,
			'MESH_TARGET_DENIED',
			'Incomplete or duplicate target authorization.',
		);
	return ids.map((id) => {
		const row = byId.get(id);
		if (
			!row ||
			row.workspaceId !== id ||
			row.targetTenantId === principal.tenantId ||
			(billing && !row.billingAgreementRef)
		)
			throw new FederatedMeshError(
				403,
				'MESH_TARGET_DENIED',
				'Target is not an authorized isolated client workspace.',
			);
		return row;
	});
}
function eventFor(tenantId: string, data: Omit<FederatedMeshPayload, 'cloudEvent'>) {
	return buildCloudEventEnvelope({
		type: FEDERATED_MESH_EVENT_TYPE,
		source: '/nrj8n/federated-mesh',
		tenantId,
		subject: data.template.slug,
		data: {
			agencyId: data.agencyId,
			templateVersion: data.template.version,
			targetCount: data.targetCount,
			syncedWorkspaceCount: data.syncedWorkspaceCount,
			meshStatus: data.meshStatus,
			completedLatencyMs: data.completedLatencyMs,
		},
	});
}
function grantFor(row: TargetRow): MeshGrant {
	return {
		workspaceId: row.workspace_id,
		targetTenantId: row.target_tenant_id,
		grantId: row.grant_id,
		grantVersion: row.grant_version,
		expectedCurrentVersion: row.expected_current_version,
		expectedCurrentDigest: row.expected_current_digest,
		billingAgreementRef: row.billing_agreement_ref,
	};
}

export async function queueFederatedRolloutTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: MeshPrincipal,
	key: string,
	raw: CreateFederatedMeshInput,
	authority: MeshAuthority,
) {
	requirePrincipal(principal);
	const input = normalize(raw);
	if (!(await authority.authorizeAgency(principal, input.agencyId, 'rollout')))
		throw new FederatedMeshError(403, 'MESH_AGENCY_FORBIDDEN', 'Agency rollout denied.');
	const template = await getTemplate(principal, input, authority),
		grants = await getTargets(
			principal,
			input.agencyId,
			template,
			input.targetWorkspaceIds,
			input.billingPassThroughEnabled,
			authority,
		);
	const requestDigest = sha256Canonical({ actorId: principal.actorId, ...input });
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.mesh.rollout',
			idempotencyKey: key,
			request: { requestDigest },
		},
		async (db) => {
			if (!(await authority.authorizeAgency(principal, input.agencyId, 'rollout')))
				throw new FederatedMeshError(403, 'MESH_AGENCY_FORBIDDEN', 'Agency rollout denied.');
			const repo = repoFor(db),
				prior = await repo.findByIdempotencyKey(principal.tenantId, key);
			if (prior) {
				if (
					prior.payload.requestDigest !== requestDigest ||
					prior.payload.createdBy !== principal.actorId
				)
					throw new FederatedMeshError(
						409,
						'IDEMPOTENCY_PAYLOAD_CONFLICT',
						'Rollout key already belongs to a different request.',
					);
				return {
					meshId: prior.id,
					targetCount: prior.payload.targetCount,
					syncedWorkspaceCount: prior.payload.syncedWorkspaceCount,
					meshStatus: prior.payload.meshStatus,
				};
			}
			// Same tenant and per-target locks serialize rollout admissions; a different
			// template version cannot bypass an already pending client deployment.
			await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [
				`nrj8n-mesh:${principal.tenantId}`,
			]);
			const targetTable = table(db, 'nrj8n_federated_mesh_targets_f76');
			for (const grant of grants) {
				const pending = await db.query(
					`SELECT id FROM ${targetTable} WHERE agency_tenant_id=$1 AND target_tenant_id=$2 AND workspace_id=$3 AND template_slug=$4 AND status='queued' LIMIT 1`,
					[principal.tenantId, grant.targetTenantId, grant.workspaceId, template.slug],
				);
				if (pending.rowCount !== 0)
					throw new FederatedMeshError(
						409,
						'MESH_TARGET_PENDING',
						'Target already has a pending deployment.',
					);
			}
			const data: Omit<FederatedMeshPayload, 'cloudEvent'> = {
				agencyId: input.agencyId,
				createdBy: principal.actorId,
				template,
				targetWorkspaceIds: input.targetWorkspaceIds,
				targetCount: grants.length,
				syncedWorkspaceCount: 0,
				billingPassThroughEnabled: input.billingPassThroughEnabled,
				requestDigest,
				targetPlanDigest: sha256Canonical({ template, grants }),
				meshStatus: 'rolling_out',
				startedAt: new Date().toISOString(),
				completedLatencyMs: null,
				degradedFallbackUsed: false,
			};
			const created = await repo.createIdempotent({
				tenantId: principal.tenantId,
				idempotencyKey: key,
				payload: { ...data, cloudEvent: eventFor(principal.tenantId, data) },
				createdBy: principal.actorId,
			});
			if (created.deduplicated)
				throw new FederatedMeshError(409, 'MESH_ROLLOUT_CHANGED', 'Rollout reservation changed.');
			const outbox = new PostgresNrj8nOutbox(db);
			for (const grant of grants) {
				const targetId = randomUUID();
				await db.query(
					`INSERT INTO ${targetTable}(id,agency_tenant_id,mesh_id,target_tenant_id,workspace_id,template_slug,grant_id,grant_version,
				expected_current_version,expected_current_digest,billing_agreement_ref,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'queued')`,
					[
						targetId,
						principal.tenantId,
						created.row.id,
						grant.targetTenantId,
						grant.workspaceId,
						template.slug,
						grant.grantId,
						grant.grantVersion,
						grant.expectedCurrentVersion,
						grant.expectedCurrentDigest,
						grant.billingAgreementRef,
					],
				);
				await outbox.enqueue({
					tenantId: principal.tenantId,
					eventKey: `mesh:${targetId}`,
					topic: TOPIC,
					payload: { meshId: created.row.id, targetId },
				});
			}
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F76',
				entityId: created.row.id,
				action: 'rollout_queued',
				latencyMs: 0,
			});
			return {
				meshId: created.row.id,
				targetCount: grants.length,
				syncedWorkspaceCount: 0,
				meshStatus: data.meshStatus,
			};
		},
	);
}

const DeployReceipt = z
	.object({
		operationId: z.string().min(1).max(255),
		targetTenantId: Ref,
		workspaceId: Ref,
		grantId: Ref,
		grantVersion: Ref,
		templateVersion: Version,
		artifactDigest: Digest,
		policyDigest: Digest,
		applied: z.literal(true),
		receiptId: Ref,
	})
	.strict();
/** Runtime must use a target-scoped credential, verify the immutable artifact
 * and policy digest, enforce grant revocation + expected-version CAS, and
 * deduplicate by stable operationId. It receives no other clients' data. */
export type MeshDeployAdapter = (request: {
	agencyTenantId: string;
	agencyId: string;
	actorId: string;
	target: MeshGrant;
	template: MeshTemplate;
	operationId: string;
	signal: AbortSignal;
}) => Promise<unknown>;
type Lease = { id: string; leaseId: string; meshId: string; targetId: string };

async function finishRollout(
	coordinator: Nrj8nMutationCoordinator,
	worker: MeshPrincipal,
	lease: Lease,
	receiptDigest: string | null,
) {
	return await coordinator.execute(
		{
			...worker,
			operation: 'nrj8n.mesh.target-outcome',
			idempotencyKey: sha256Canonical({ id: lease.id, leaseId: lease.leaseId }),
			request: { ...lease, receiptDigest },
		},
		async (db) => {
			const active = await db.query(
				`SELECT id FROM ${table(db, 'nrj8n_mutation_outbox')} WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4
			AND delivered_at IS NULL AND lease_until>clock_timestamp() AND payload_json->>'meshId'=$5 AND payload_json->>'targetId'=$6 FOR UPDATE`,
				[worker.tenantId, lease.id, lease.leaseId, TOPIC, lease.meshId, lease.targetId],
			);
			if (active.rowCount !== 1)
				throw new FederatedMeshError(409, 'MESH_LEASE_LOST', 'Rollout target lease expired.');
			const locked = await db.query(
				`SELECT id FROM ${table(db, 'nrj8n_federated_mesh_f76')} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
				[worker.tenantId, lease.meshId],
			);
			const repo = repoFor(db),
				mesh = await repo.findById(worker.tenantId, lease.meshId);
			const targets = table(db, 'nrj8n_federated_mesh_targets_f76');
			const found = await db.query<TargetRow>(
				`SELECT * FROM ${targets} WHERE agency_tenant_id=$1 AND mesh_id=$2 AND id=$3 AND status='queued' FOR UPDATE`,
				[worker.tenantId, lease.meshId, lease.targetId],
			);
			const target = found.rows[0];
			if (
				locked.rowCount !== 1 ||
				!mesh ||
				!target ||
				!['rolling_out', 'degraded'].includes(mesh.payload.meshStatus)
			)
				throw new FederatedMeshError(409, 'MESH_TARGET_CHANGED', 'Target rollout changed.');
			const outbox = new PostgresNrj8nOutbox(db);
			if (receiptDigest === null) {
				if (
					!(await outbox.retry(
						worker.tenantId,
						lease.id,
						lease.leaseId,
						Math.min(60, 2 ** Math.min(target.attempts, 6)),
					))
				)
					throw new FederatedMeshError(409, 'MESH_LEASE_LOST', 'Rollout target lease expired.');
				await db.query(
					`UPDATE ${targets} SET attempts=attempts+1 WHERE agency_tenant_id=$1 AND id=$2`,
					[worker.tenantId, target.id],
				);
				const data: Omit<FederatedMeshPayload, 'cloudEvent'> = {
					...mesh.payload,
					meshStatus: 'degraded',
					degradedFallbackUsed: true,
				};
				await repo.updateWithOptimisticLock({
					tenantId: worker.tenantId,
					id: mesh.id,
					expectedVersion: mesh.version,
					payload: { ...data, cloudEvent: eventFor(worker.tenantId, data) },
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: worker.tenantId,
					actorId: worker.actorId,
					featureId: 'R03-F76',
					entityId: mesh.id,
					action: 'target_retry',
					latencyMs: 0,
				});
				return {
					meshId: mesh.id,
					status: 'retrying',
					syncedWorkspaceCount: mesh.payload.syncedWorkspaceCount,
				};
			}
			if (!(await outbox.complete(worker.tenantId, lease.id, lease.leaseId)))
				throw new FederatedMeshError(409, 'MESH_LEASE_LOST', 'Rollout target lease expired.');
			await db.query(
				`UPDATE ${targets} SET status='synced',attempts=attempts+1,receipt_digest=$1,applied_at=clock_timestamp() WHERE agency_tenant_id=$2 AND id=$3`,
				[receiptDigest, worker.tenantId, target.id],
			);
			const synced = mesh.payload.syncedWorkspaceCount + 1,
				complete = synced === mesh.payload.targetCount;
			if (synced > mesh.payload.targetCount) throw new Error('Mesh count overflow.');
			const data: Omit<FederatedMeshPayload, 'cloudEvent'> = {
				...mesh.payload,
				syncedWorkspaceCount: synced,
				meshStatus: complete
					? 'synced'
					: mesh.payload.degradedFallbackUsed
						? 'degraded'
						: 'rolling_out',
				completedLatencyMs: complete
					? Math.max(0, Date.now() - Date.parse(mesh.payload.startedAt))
					: null,
			};
			await repo.updateWithOptimisticLock({
				tenantId: worker.tenantId,
				id: mesh.id,
				expectedVersion: mesh.version,
				payload: { ...data, cloudEvent: eventFor(worker.tenantId, data) },
			});
			// A receipt-linked billing intent is NOT a charge. The authorized billing
			// service must resolve the actual agreement/rates and deduplicate the event.
			if (mesh.payload.billingPassThroughEnabled && target.billing_agreement_ref) {
				await outbox.enqueue({
					tenantId: worker.tenantId,
					eventKey: `mesh-billing:${target.id}`,
					topic: BILLING_TOPIC,
					payload: {
						targetId: target.id,
						meshId: mesh.id,
						targetTenantId: target.target_tenant_id,
						workspaceId: target.workspace_id,
						billingAgreementRef: target.billing_agreement_ref,
						receiptDigest,
					},
				});
			}
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: worker.tenantId,
				actorId: worker.actorId,
				featureId: 'R03-F76',
				entityId: mesh.id,
				action: 'target_applied_receipt',
				latencyMs: 0,
			});
			return { meshId: mesh.id, status: data.meshStatus, syncedWorkspaceCount: synced };
		},
	);
}

export async function dispatchFederatedTarget(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	worker: MeshPrincipal,
	authority: MeshAuthority,
	deploy: MeshDeployAdapter,
) {
	requirePrincipal(worker);
	const claims = await new PostgresNrj8nOutbox(db).claim(worker.tenantId, 1, 60, TOPIC);
	for (const claim of claims) {
		const data = claim.payload;
		if (
			!data ||
			typeof data !== 'object' ||
			Array.isArray(data) ||
			typeof data.meshId !== 'string' ||
			typeof data.targetId !== 'string'
		)
			throw new FederatedMeshError(409, 'MESH_INTENT_INVALID', 'Invalid target intent.');
		const mesh = await repoFor(db).findById(worker.tenantId, data.meshId);
		const found = await db.query<TargetRow>(
			`SELECT * FROM ${table(db, 'nrj8n_federated_mesh_targets_f76')} WHERE agency_tenant_id=$1 AND mesh_id=$2 AND id=$3 AND status='queued'`,
			[worker.tenantId, data.meshId, data.targetId],
		);
		const target = found.rows[0];
		if (!mesh || !target)
			throw new FederatedMeshError(409, 'MESH_TARGET_CHANGED', 'Target rollout changed.');
		const requester = { tenantId: mesh.tenantId, actorId: mesh.payload.createdBy },
			stored = grantFor(target);
		const operationId = `mesh:${target.id}`,
			controller = new AbortController();
		let timer: ReturnType<typeof setTimeout> | undefined;
		let receiptDigest: string | null = null;
		try {
			await Promise.race([
				(async () => {
					if (
						!(await authority.authorizeAgency(worker, mesh.payload.agencyId, 'dispatch')) ||
						!(await authority.authorizeAgency(requester, mesh.payload.agencyId, 'rollout'))
					)
						return;
					const fresh = TemplateSchema.parse(
						await authority.resolveTemplate(
							requester,
							mesh.payload.agencyId,
							mesh.payload.template.slug,
							mesh.payload.template.version,
						),
					);
					if (canonicalNrj8nJson(fresh) !== canonicalNrj8nJson(mesh.payload.template)) return;
					const [grant] = await getTargets(
						requester,
						mesh.payload.agencyId,
						fresh,
						[target.workspace_id],
						mesh.payload.billingPassThroughEnabled,
						authority,
					);
					if (!grant || !sameMeshAuthorization(grant, stored, fresh) || controller.signal.aborted)
						return;
					const receipt = DeployReceipt.parse(
						await deploy({
							agencyTenantId: worker.tenantId,
							agencyId: mesh.payload.agencyId,
							actorId: requester.actorId,
							target: stored,
							template: fresh,
							operationId,
							signal: controller.signal,
						}),
					);
					if (controller.signal.aborted || !matchesMeshReceipt(receipt, operationId, grant, fresh))
						return;
					const [after] = await getTargets(
						requester,
						mesh.payload.agencyId,
						fresh,
						[target.workspace_id],
						mesh.payload.billingPassThroughEnabled,
						authority,
					);
					if (!after || !sameMeshAuthorization(after, stored, fresh) || controller.signal.aborted)
						return;
					receiptDigest = sha256Canonical(receipt);
				})(),
				new Promise<void>((_resolve, reject) => {
					timer = setTimeout(() => {
						controller.abort();
						reject(new Error('Mesh provider deadline exceeded.'));
					}, 20_000);
				}),
			]);
		} catch {
			/* Denial, revocation, mismatch or provider failure is not sync success. */
		} finally {
			if (timer !== undefined) clearTimeout(timer);
		}
		return await finishRollout(
			coordinator,
			worker,
			{ id: claim.id, leaseId: claim.leaseId, meshId: mesh.id, targetId: target.id },
			receiptDigest,
		);
	}
	return null;
}

export async function archiveFederatedRolloutTransaction(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: MeshPrincipal,
	id: string,
	key: string,
	raw: UpdateFederatedMeshInput,
	authority: MeshAuthority,
) {
	const input = UpdateFederatedMeshSchema.parse(raw),
		prior = await repoFor(db).findById(principal.tenantId, id);
	if (!prior || !(await authority.authorizeAgency(principal, prior.payload.agencyId, 'archive')))
		throw new FederatedMeshError(404, 'MESH_NOT_FOUND', 'Rollout not found.');
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.mesh.archive',
			idempotencyKey: key,
			request: { id, version: input.version },
		},
		async (transaction) => {
			const repo = repoFor(transaction),
				mesh = await repo.findById(principal.tenantId, id);
			if (
				!mesh ||
				mesh.payload.meshStatus !== 'synced' ||
				mesh.version !== input.version ||
				!(await authority.authorizeAgency(principal, mesh.payload.agencyId, 'archive'))
			)
				throw new FederatedMeshError(
					409,
					'MESH_STATE_CONFLICT',
					'Only fully acknowledged rollouts may be archived.',
				);
			const data: Omit<FederatedMeshPayload, 'cloudEvent'> = {
				...mesh.payload,
				meshStatus: 'archived',
			};
			await repo.updateWithOptimisticLock({
				tenantId: principal.tenantId,
				id,
				expectedVersion: mesh.version,
				payload: { ...data, cloudEvent: eventFor(principal.tenantId, data) },
			});
			await new PostgresUsageLedgerRepository(transaction).append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F76',
				entityId: id,
				action: 'archive',
				latencyMs: 0,
			});
			return { meshId: id, status: 'archived' };
		},
	);
}

export class FederatedMeshService {
	constructor(private readonly repo: PostgresBatch16FeatureRepository<FederatedMeshPayload>) {}
	async list(tenantId: string, limit = 50) {
		return await this.repo.listByTenant(tenantId, limit);
	}
	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}
	async remove(tenantId: string, id: string): Promise<boolean> {
		if (!(await this.repo.findById(tenantId, id))) return false;
		throw new FederatedMeshError(
			409,
			'MESH_HISTORY_IMMUTABLE',
			'Rollout evidence cannot be deleted.',
		);
	}
}
