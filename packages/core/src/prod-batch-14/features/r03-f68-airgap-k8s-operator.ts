import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	type Nrj8nJson,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildAirgapManifests,
	verifyAirgapReceipt,
	type AirgapApprovedProfile,
	type AirgapDeploymentConfig,
	type AirgapReceipt,
} from './r03-f68-airgap-manifests';

export const AIRGAP_K8S_EVENT_TYPE =
	'com.kestrel.r03.air_gapped_enterprise_kubernetes_operator_vault_sync.v1';
const label = z.string().regex(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/);
const version = z.number().int().min(1).max(2_147_483_646);
const bounds = {
	minReplicas: z.number().int().min(2).max(50),
	maxReplicas: z.number().int().min(2).max(50),
	targetJobsPerWorker: z.number().int().min(1).max(1000),
};
export const CreateAirgapK8sSchema = z
	.object({
		clusterName: label.max(40),
		namespace: label,
		registryHost: z.string().min(3).max(253),
		secretsProvider: z.enum(['hashicorp_vault', 'aws_kms', 'r08_e2ee_kms']),
		...bounds,
	})
	.strict()
	.refine((value) => value.minReplicas <= value.maxReplicas);
export const UpdateAirgapK8sSchema = z.discriminatedUnion('action', [
	z.object({ action: z.literal('replan'), version, ...bounds }).strict(),
	z
		.object({
			action: z.literal('record_observation'),
			version,
			receiptId: z.string().min(1).max(255),
		})
		.strict(),
	z.object({ action: z.literal('archive_plan'), version }).strict(),
]);
export type CreateAirgapK8sInput = z.infer<typeof CreateAirgapK8sSchema>;
export type UpdateAirgapK8sInput = z.infer<typeof UpdateAirgapK8sSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'create' | 'read' | 'replan' | 'record_observation' | 'archive_plan';
type Status = 'planned' | 'observed_ready' | 'archived';
export type AirgapAuthorizer = (
	p: Principal,
	clusterName: string,
	namespace: string,
	action: Action,
) => Promise<boolean>;
export type AirgapProfileProvider = (
	p: Principal,
	config: AirgapDeploymentConfig,
) => Promise<AirgapApprovedProfile | null>;
export type AirgapObservationProvider = (
	p: Principal,
	clusterUid: string,
	operationId: string,
	receiptId: string,
) => Promise<AirgapReceipt | null>;
export interface AirgapK8sPayload {
	config: AirgapDeploymentConfig;
	profile: AirgapApprovedProfile;
	operationId: string;
	manifestDigest: string;
	manifestJson: Nrj8nJson;
	observation: ReturnType<typeof verifyAirgapReceipt> | null;
}
interface PlanRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: Status;
	version: number;
	payload_json: AirgapK8sPayload;
}
export class AirgapK8sOperatorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AirgapK8sOperatorError';
	}
}
const plans = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_airgap_k8s_operator_f68');
const observations = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_airgap_receipts_f68');
const checksum = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
function normalizeProfile(value: AirgapApprovedProfile): AirgapApprovedProfile {
	const peer = (x: AirgapApprovedProfile['dns']) => ({
		namespace: x.namespace,
		labelKey: x.labelKey,
		labelValue: x.labelValue,
	});
	return {
		tenantId: value.tenantId,
		clusterUid: value.clusterUid,
		clusterName: value.clusterName,
		namespace: value.namespace,
		registryHost: value.registryHost,
		imageRepository: value.imageRepository,
		imageDigest: value.imageDigest,
		fipsModuleEvidenceDigest: value.fipsModuleEvidenceDigest,
		tlsPolicyEvidenceDigest: value.tlsPolicyEvidenceDigest,
		dedicatedNamespaceAttestationDigest: value.dedicatedNamespaceAttestationDigest,
		multiMainLicensed: value.multiMainLicensed,
		imagePullSecret: value.imagePullSecret,
		tlsSecret: value.tlsSecret,
		caSecret: value.caSecret,
		secretStoreName: value.secretStoreName,
		secretStoreKind: value.secretStoreKind,
		secretApiVersion: value.secretApiVersion,
		secretsProvider: value.secretsProvider,
		remoteSecretKey: value.remoteSecretKey,
		dns: peer(value.dns),
		postgres: peer(value.postgres),
		redis: peer(value.redis),
		ingress: peer(value.ingress),
		queueMetricName: value.queueMetricName,
	};
}
function dto(row: PlanRow) {
	const { config, operationId, manifestDigest, observation } = row.payload_json;
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		config: { ...config },
		operationId,
		manifestDigest,
		observation: observation ? { ...observation } : null,
	};
}
async function readRow(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const result = await db.query<PlanRow>(
		`SELECT id,tenant_id,status,version,payload_json FROM ${plans(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	return result.rows[0] ?? null;
}
async function record(db: SqlQueryExecutor, p: Principal, row: PlanRow, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F68',
		entityId: row.id,
		action,
		latencyMs: 0,
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f68:' + row.id + ':' + row.version,
		topic: AIRGAP_K8S_EVENT_TYPE,
		payload: {
			planId: row.id,
			operationId: row.payload_json.operationId,
			manifestDigest: row.payload_json.manifestDigest,
			status: row.status,
			version: row.version,
		},
	});
}

/** Generate actual declarative manifests. This service never applies them to
 * Kubernetes or calls a secret provider. A trusted deployment observation is
 * required before recording ready state; no caller-declared deployment time. */
export class AirgapK8sOperatorService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: AirgapAuthorizer,
		private readonly resolveProfile: AirgapProfileProvider,
		private readonly readObservation: AirgapObservationProvider,
	) {}
	private async requireAccess(p: Principal, c: AirgapDeploymentConfig, action: Action) {
		if (
			!p.tenantId ||
			!p.actorId ||
			!(await this.authorize(p, c.clusterName, c.namespace, action))
		) {
			throw new AirgapK8sOperatorError(
				403,
				'AIRGAP_ACCESS_DENIED',
				'Cluster configuration access denied.',
			);
		}
	}
	private async build(p: Principal, config: AirgapDeploymentConfig): Promise<AirgapK8sPayload> {
		const approved = await this.resolveProfile(p, config);
		if (!approved)
			throw new AirgapK8sOperatorError(
				403,
				'AIRGAP_PROFILE_REQUIRED',
				'Approved cluster and FIPS/registry/network evidence required.',
			);
		const profile = normalizeProfile(approved);
		const generated = buildAirgapManifests(p.tenantId, config, profile);
		return {
			config,
			profile,
			operationId: randomUUID(),
			manifestDigest: generated.digest,
			manifestJson: JSON.parse(canonicalNrj8nJson(generated.manifests)) as Nrj8nJson,
			observation: null,
		};
	}
	async create(p: Principal, idempotencyKey: string, raw: unknown) {
		const config = CreateAirgapK8sSchema.parse(raw);
		await this.requireAccess(p, config, 'create');
		const payload = await this.build(p, config);
		return await this.coordinator.execute(
			{ ...p, operation: 'f68.create', idempotencyKey, request: { ...config } },
			async (db) => {
				const id = randomUUID();
				const result = await db.query<PlanRow>(
					`INSERT INTO ${plans(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
			 VALUES($1,$2,$3,'planned',$4::jsonb,$5) ON CONFLICT(tenant_id,cluster_name,namespace) DO NOTHING
			 RETURNING id,tenant_id,status,version,payload_json`,
					[
						id,
						p.tenantId,
						id,
						canonicalNrj8nJson(payload),
						checksum({ id, tenantId: p.tenantId, version: 1, payload }),
					],
				);
				if (!result.rows[0])
					throw new AirgapK8sOperatorError(
						409,
						'AIRGAP_PLAN_EXISTS',
						'Cluster/namespace already has a plan.',
					);
				await record(db, p, result.rows[0], 'airgap_plan_created');
				return dto(result.rows[0]);
			},
		);
	}
	async getById(p: Principal, id: string) {
		const row = await readRow(this.db, p, id);
		if (!row) return null;
		await this.requireAccess(p, row.payload_json.config, 'read');
		return {
			...dto(row),
			manifestJson: row.payload_json.manifestJson,
			observationFresh:
				row.payload_json.observation !== null &&
				Date.now() - row.payload_json.observation.observedAtMs <= 60_000,
		};
	}
	async update(p: Principal, id: string, idempotencyKey: string, raw: unknown) {
		const input = UpdateAirgapK8sSchema.parse(raw);
		const visible = await readRow(this.db, p, id);
		if (!visible) return null;
		await this.requireAccess(p, visible.payload_json.config, input.action);
		let replacement: AirgapK8sPayload | null = null;
		let observation: ReturnType<typeof verifyAirgapReceipt> | null = null;
		if (input.action === 'replan') {
			replacement = await this.build(p, {
				...visible.payload_json.config,
				minReplicas: input.minReplicas,
				maxReplicas: input.maxReplicas,
				targetJobsPerWorker: input.targetJobsPerWorker,
			});
		} else if (input.action === 'record_observation') {
			const payload = visible.payload_json;
			const approved = await this.resolveProfile(p, payload.config);
			if (!approved || checksum(normalizeProfile(approved)) !== checksum(payload.profile))
				throw new AirgapK8sOperatorError(
					409,
					'AIRGAP_PROFILE_CHANGED',
					'Approved deployment profile changed; replan first.',
				);
			const receipt = await this.readObservation(
				p,
				payload.profile.clusterUid,
				payload.operationId,
				input.receiptId,
			);
			if (!receipt || receipt.receiptId !== input.receiptId)
				throw new AirgapK8sOperatorError(
					404,
					'AIRGAP_RECEIPT_MISSING',
					'Verified cluster observation not found.',
				);
			observation = verifyAirgapReceipt(
				{
					tenantId: p.tenantId,
					operationId: payload.operationId,
					config: payload.config,
					profile: payload.profile,
					manifestDigest: payload.manifestDigest,
				},
				receipt,
				Date.now(),
			);
		}
		const request: Nrj8nJson =
			input.action === 'replan'
				? { id, ...input, manifestDigest: replacement?.manifestDigest ?? null }
				: input.action === 'record_observation'
					? { id, ...input, receiptDigest: observation?.receiptDigest ?? null }
					: { id, ...input };
		return await this.coordinator.execute(
			{ ...p, operation: 'f68.update', idempotencyKey, request },
			async (db) => {
				const row = await readRow(db, p, id, true);
				if (
					!row ||
					row.version !== input.version ||
					row.payload_json.operationId !== visible.payload_json.operationId
				)
					throw new AirgapK8sOperatorError(409, 'VERSION_CONFLICT', 'Plan version changed.');
				if (row.status === 'archived')
					throw new AirgapK8sOperatorError(409, 'AIRGAP_ARCHIVED', 'Archived plan is terminal.');
				let payload = row.payload_json,
					status: Status;
				if (input.action === 'replan' && replacement) {
					payload = replacement;
					status = 'planned';
				} else if (input.action === 'record_observation' && observation) {
					if (payload.observation && observation.observedAtMs <= payload.observation.observedAtMs)
						throw new AirgapK8sOperatorError(
							409,
							'AIRGAP_STALE_RECEIPT',
							'Observation is not newer than current evidence.',
						);
					const inserted = await db.query(
						`INSERT INTO ${observations(db)}(tenant_id,plan_id,operation_id,receipt_id,manifest_digest,receipt_json,receipt_digest)
				 VALUES($1,$2,$3,$4,$5,$6::jsonb,$7) ON CONFLICT(tenant_id,plan_id,receipt_id) DO NOTHING RETURNING receipt_id`,
						[
							p.tenantId,
							id,
							payload.operationId,
							observation.receiptId,
							payload.manifestDigest,
							canonicalNrj8nJson(observation),
							observation.receiptDigest,
						],
					);
					if (inserted.rowCount !== 1)
						throw new AirgapK8sOperatorError(
							409,
							'AIRGAP_RECEIPT_REUSED',
							'Observation already recorded.',
						);
					payload = { ...payload, observation };
					status = 'observed_ready';
				} else if (input.action === 'archive_plan') {
					status = 'archived';
				} else throw new Error('Plan update evidence unavailable.');
				const result = await db.query<PlanRow>(
					`UPDATE ${plans(db)} SET status=$3,payload_json=$4::jsonb,audit_checksum=$5,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 AND version=$6 RETURNING id,tenant_id,status,version,payload_json`,
					[
						p.tenantId,
						id,
						status,
						canonicalNrj8nJson(payload),
						checksum({ id, tenantId: p.tenantId, status, payload, version: row.version + 1 }),
						row.version,
					],
				);
				if (!result.rows[0])
					throw new AirgapK8sOperatorError(409, 'VERSION_CONFLICT', 'Plan version changed.');
				await record(db, p, result.rows[0], 'airgap_' + input.action);
				return dto(result.rows[0]);
			},
		);
	}
	/** Archive plan metadata only: do not destroy a real cluster. */
	async delete(p: Principal, id: string, idempotencyKey: string, expectedVersion: number) {
		return await this.update(p, id, idempotencyKey, {
			action: 'archive_plan',
			version: expectedVersion,
		});
	}
}
export { buildAirgapManifests, verifyAirgapReceipt };
export type { AirgapApprovedProfile, AirgapDeploymentConfig, AirgapReceipt };
