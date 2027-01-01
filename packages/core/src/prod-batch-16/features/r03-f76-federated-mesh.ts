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
import type { PostgresBatch16FeatureRepository } from '../db/batch16-postgres-repository';

export const FEDERATED_MESH_EVENT_TYPE =
	'com.kestrel.r03.cross_workspace_federated_workflow_mesh.v1';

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

export const CreateFederatedMeshSchema = z.object({
	agencyId: z.string().min(3).max(128),
	templateSlug: z.string().min(3).max(128),
	templateVersion: z.string().regex(/^\d+\.\d+\.\d+$/),
	targetWorkspaceIds: z.array(z.string().min(2).max(128)).min(1).max(200),
	enforceR22Isolation: z.boolean().default(true),
	billingPassThroughEnabled: z.boolean().default(true),
});

export const UpdateFederatedMeshSchema = z.object({
	version: z.number().int().min(1),
	meshStatus: z.enum(['staged', 'rolling_out', 'synced', 'degraded', 'archived']),
	syncedWorkspaceCount: z.number().int().min(0).max(200),
});

export type CreateFederatedMeshInput = z.infer<typeof CreateFederatedMeshSchema>;
export type UpdateFederatedMeshInput = z.infer<typeof UpdateFederatedMeshSchema>;

export interface FederatedMeshPayload {
	agencyId: string;
	templateSlug: string;
	templateVersion: string;
	targetWorkspaceIds: string[];
	syncedWorkspaceCount: number;
	enforceR22Isolation: boolean;
	billingPassThroughEnabled: boolean;
	zeroCrossoverDigestSha256: string;
	estimatedPushLatencyMs: number;
	meshStatus: 'staged' | 'rolling_out' | 'synced' | 'degraded' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class FederatedMeshService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch16FeatureRepository<FederatedMeshPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateFederatedMeshInput,
	): Promise<{
		record: FeatureStateRow<FederatedMeshPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateFederatedMeshSchema.parse(rawInput);

		if (!input.enforceR22Isolation) {
			throw new FederatedMeshError(
				403,
				'R22_ISOLATION_REQUIRED',
				'Agency federated fleet push requires R22 tenant isolation to guarantee zero data crossover.',
			);
		}

		const uniqueWorkspaces = Array.from(new Set(input.targetWorkspaceIds));
		if (uniqueWorkspaces.length !== input.targetWorkspaceIds.length) {
			throw new FederatedMeshError(
				400,
				'DUPLICATE_TARGET_WORKSPACE',
				'Duplicate target workspace IDs are not permitted in a federated fleet rollout.',
			);
		}

		const degraded = this.circuitBreaker.getState() === 'OPEN';
		const digest = sha256Canonical({
			tenantId: principal.tenantId,
			agencyId: input.agencyId,
			templateSlug: input.templateSlug,
			templateVersion: input.templateVersion,
			targetWorkspaceIds: uniqueWorkspaces,
		});

		const payload: FederatedMeshPayload = {
			agencyId: input.agencyId,
			templateSlug: input.templateSlug,
			templateVersion: input.templateVersion,
			targetWorkspaceIds: uniqueWorkspaces,
			syncedWorkspaceCount: degraded ? 0 : uniqueWorkspaces.length,
			enforceR22Isolation: true,
			billingPassThroughEnabled: input.billingPassThroughEnabled,
			zeroCrossoverDigestSha256: digest,
			estimatedPushLatencyMs: Math.min(28_000, uniqueWorkspaces.length * 180),
			meshStatus: degraded ? 'degraded' : 'synced',
			degradedFallbackUsed: degraded,
			cloudEvent: buildCloudEventEnvelope({
				type: FEDERATED_MESH_EVENT_TYPE,
				source: `/nrj8n/tenants/${principal.tenantId}/federated-mesh`,
				subject: input.templateSlug,
				tenantId: principal.tenantId,
				data: {
					agencyId: input.agencyId,
					templateVersion: input.templateVersion,
					workspaceCount: uniqueWorkspaces.length,
				},
			}),
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F76',
				entityId: row.id,
				action: 'federated_mesh_push',
				latencyMs: Math.max(1, Date.now() - startedAt),
			});
		}

		return { record: row, deduplicated, latencyMs: Math.max(1, Date.now() - startedAt) };
	}

	async list(tenantId: string, limit = 50): Promise<FeatureStateRow<FederatedMeshPayload>[]> {
		return await this.repo.listByTenant(tenantId, limit);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<FederatedMeshPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateFederatedMeshInput,
	): Promise<FeatureStateRow<FederatedMeshPayload>> {
		const input = UpdateFederatedMeshSchema.parse(rawInput);
		const current = await this.repo.findById(principal.tenantId, id);
		if (!current) {
			throw new FederatedMeshError(404, 'MESH_NOT_FOUND', `Federated mesh ${id} not found`);
		}
		if (input.syncedWorkspaceCount > current.payload.targetWorkspaceIds.length) {
			throw new FederatedMeshError(
				400,
				'SYNCED_COUNT_EXCEEDS_TARGETS',
				'syncedWorkspaceCount cannot exceed targetWorkspaceIds length.',
			);
		}
		return await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current.payload,
				meshStatus: input.meshStatus,
				syncedWorkspaceCount: input.syncedWorkspaceCount,
			},
		});
	}

	async remove(tenantId: string, id: string): Promise<boolean> {
		return await this.repo.deleteById(tenantId, id);
	}
}
