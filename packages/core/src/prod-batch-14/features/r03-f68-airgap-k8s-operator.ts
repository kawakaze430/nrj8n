import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch14FeatureRepository } from '../db/batch14-postgres-repository';

export const AIRGAP_K8S_EVENT_TYPE =
	'com.kestrel.r03.air_gapped_enterprise_kubernetes_operator_vault_sync.v1';

const FORBIDDEN_PUBLIC_REGISTRIES = ['docker.io', 'ghcr.io', 'gcr.io', 'quay.io'] as const;

export class AirgapK8sOperatorError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AirgapK8sOperatorError';
	}
}

export const CreateAirgapK8sSchema = z.object({
	clusterName: z.string().min(3).max(128),
	registryHost: z.string().min(3).max(255),
	secretsProvider: z.enum(['hashicorp_vault', 'aws_kms', 'r08_e2ee_kms']),
	fips140TlsEnabled: z.boolean().default(true),
	outboundTelemetryDisabled: z.boolean().default(true),
	minReplicas: z.number().int().min(2).max(50).default(2),
	maxReplicas: z.number().int().min(2).max(50).default(50),
	deployDurationSeconds: z.number().int().min(1).max(600).default(420),
	namespace: z.string().min(2).max(63).default('nrj8n-sovereign'),
});

export const UpdateAirgapK8sSchema = z.object({
	version: z.number().int().min(1),
	targetReplicas: z.number().int().min(2).max(50).optional(),
	syncAction: z.enum(['reconcile_secrets', 'scale_workers', 'pause_operator', 'archive']),
});

export type CreateAirgapK8sInput = z.infer<typeof CreateAirgapK8sSchema>;
export type UpdateAirgapK8sInput = z.infer<typeof UpdateAirgapK8sSchema>;

export interface AirgapK8sPayload {
	clusterName: string;
	namespace: string;
	registryHost: string;
	secretsProvider: 'hashicorp_vault' | 'aws_kms' | 'r08_e2ee_kms';
	fips140TlsEnabled: boolean;
	outboundTelemetryDisabled: boolean;
	minReplicas: number;
	maxReplicas: number;
	currentReplicas: number;
	deployDurationSeconds: number;
	externalSecretsCrdManifestSha256: string;
	operatorStatus: 'healthy' | 'reconciling' | 'paused' | 'archived';
	lastSyncedAt: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class AirgapK8sOperatorService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch14FeatureRepository<AirgapK8sPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateAirgapK8sInput,
	): Promise<{
		record: FeatureStateRow<AirgapK8sPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateAirgapK8sSchema.parse(rawInput);

		if (input.outboundTelemetryDisabled === false) {
			throw new AirgapK8sOperatorError(
				403,
				'AIRGAP_OUTBOUND_TELEMETRY_FORBIDDEN',
				'Outbound telemetry must remain disabled in air-gapped sovereign clusters.',
			);
		}
		if (input.fips140TlsEnabled === false) {
			throw new AirgapK8sOperatorError(
				400,
				'AIRGAP_FIPS_TLS_REQUIRED',
				'FIPS-140-3 TLS is required for air-gapped enterprise deployments.',
			);
		}
		if (input.maxReplicas < input.minReplicas) {
			throw new AirgapK8sOperatorError(
				400,
				'AIRGAP_INVALID_HPA_BOUNDS',
				'maxReplicas cannot be less than minReplicas.',
			);
		}
		const lowerRegistry = input.registryHost.toLowerCase();
		if (FORBIDDEN_PUBLIC_REGISTRIES.some((pub) => lowerRegistry.includes(pub))) {
			throw new AirgapK8sOperatorError(
				400,
				'AIRGAP_PUBLIC_REGISTRY_FORBIDDEN',
				`Public registry "${input.registryHost}" is forbidden; configure a private air-gapped registry.`,
			);
		}

		const externalSecretsCrdManifestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			clusterName: input.clusterName,
			namespace: input.namespace,
			registryHost: input.registryHost,
			secretsProvider: input.secretsProvider,
			fips140TlsEnabled: input.fips140TlsEnabled,
		});

		const nowIso = new Date().toISOString();
		const cloudEvent = buildCloudEventEnvelope({
			type: AIRGAP_K8S_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f68',
			subject: input.clusterName,
			tenantId: principal.tenantId,
			data: {
				clusterName: input.clusterName,
				secretsProvider: input.secretsProvider,
				minReplicas: input.minReplicas,
				maxReplicas: input.maxReplicas,
				externalSecretsCrdManifestSha256,
			},
		});

		const payload: AirgapK8sPayload = {
			clusterName: input.clusterName,
			namespace: input.namespace,
			registryHost: input.registryHost,
			secretsProvider: input.secretsProvider,
			fips140TlsEnabled: input.fips140TlsEnabled,
			outboundTelemetryDisabled: input.outboundTelemetryDisabled,
			minReplicas: input.minReplicas,
			maxReplicas: input.maxReplicas,
			currentReplicas: input.minReplicas,
			deployDurationSeconds: input.deployDurationSeconds,
			externalSecretsCrdManifestSha256,
			operatorStatus: 'healthy',
			lastSyncedAt: nowIso,
			degradedFallbackUsed: this.circuitBreaker.getState() === 'OPEN',
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F68',
			entityId: row.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs,
		});

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		principal: { tenantId: string },
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<AirgapK8sPayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<AirgapK8sPayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateAirgapK8sInput,
	): Promise<{
		record: FeatureStateRow<AirgapK8sPayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateAirgapK8sSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		if (
			input.targetReplicas !== undefined &&
			(input.targetReplicas < current.minReplicas || input.targetReplicas > current.maxReplicas)
		) {
			throw new AirgapK8sOperatorError(
				400,
				'AIRGAP_HPA_SCALE_OUT_OF_BOUNDS',
				`targetReplicas (${input.targetReplicas}) must be within [${current.minReplicas}, ${current.maxReplicas}].`,
			);
		}

		const nextReplicas = input.targetReplicas ?? current.currentReplicas;
		const nextStatus: AirgapK8sPayload['operatorStatus'] =
			input.syncAction === 'reconcile_secrets'
				? 'reconciling'
				: input.syncAction === 'pause_operator'
					? 'paused'
					: input.syncAction === 'archive'
						? 'archived'
						: 'healthy';

		const nowIso = new Date().toISOString();
		const cloudEvent = buildCloudEventEnvelope({
			type: AIRGAP_K8S_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f68',
			subject: current.clusterName,
			tenantId: principal.tenantId,
			data: {
				clusterName: current.clusterName,
				syncAction: input.syncAction,
				currentReplicas: nextReplicas,
				operatorStatus: nextStatus,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				currentReplicas: nextReplicas,
				operatorStatus: nextStatus,
				lastSyncedAt: nowIso,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F68',
				entityId: id,
				action: input.syncAction,
				latencyMs,
			});
		}

		return { record: updated, latencyMs };
	}

	async delete(principal: { tenantId: string; actorId: string }, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F68',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
