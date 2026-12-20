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

export const SUBWORKFLOW_REGISTRY_EVENT_TYPE =
	'com.kestrel.r03.sub_workflow_package_registry_semantic_versioning.v1';

const SEMVER_REGEX = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

export class SubworkflowRegistryError extends Error {
	constructor(
		public readonly statusCode: number,
		public readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SubworkflowRegistryError';
	}
}

export const CreateSubworkflowPackageSchema = z.object({
	packageName: z.string().min(3).max(128),
	visibility: z.enum(['private_org', 'public_marketplace']).default('private_org'),
	semver: z.string().regex(SEMVER_REGEX, 'Expected valid SemVer string (e.g. 1.4.2)'),
	pinnedCallersCount: z.number().int().min(0).max(10_000).default(1),
	rebacPublishScope: z.enum(['org_maintainer', 'org_admin', 'marketplace_publisher']),
	workflowDigestSource: z.record(z.string(), z.unknown()),
	dependencyAlertsEnabled: z.boolean().default(true),
});

export const UpdateSubworkflowPackageSchema = z.object({
	version: z.number().int().min(1),
	targetSemver: z.string().regex(SEMVER_REGEX, 'Expected valid SemVer string'),
	action: z.enum(['publish_version', 'rollback_callers', 'archive']),
	pinnedCallersCount: z.number().int().min(0).max(10_000).optional(),
});

export type CreateSubworkflowPackageInput = z.infer<typeof CreateSubworkflowPackageSchema>;
export type UpdateSubworkflowPackageInput = z.infer<typeof UpdateSubworkflowPackageSchema>;

export interface SubworkflowPackagePayload {
	packageName: string;
	visibility: 'private_org' | 'public_marketplace';
	currentSemver: string;
	versionHistory: string[];
	pinnedCallersCount: number;
	rebacPublishScope: 'org_maintainer' | 'org_admin' | 'marketplace_publisher';
	ociManifestDigestSha256: string;
	dependencyAlertsEnabled: boolean;
	packageStatus: 'published' | 'rolled_back' | 'archived';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class SubworkflowRegistryService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch14FeatureRepository<SubworkflowPackagePayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateSubworkflowPackageInput,
	): Promise<{
		record: FeatureStateRow<SubworkflowPackagePayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateSubworkflowPackageSchema.parse(rawInput);

		if (
			input.visibility === 'public_marketplace' &&
			input.rebacPublishScope !== 'marketplace_publisher'
		) {
			throw new SubworkflowRegistryError(
				403,
				'SUBWORKFLOW_PUBLISH_ACL_DENIED',
				'Public marketplace publishing requires marketplace_publisher R22 ACL scope.',
			);
		}

		const ociManifestDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			packageName: input.packageName,
			semver: input.semver,
			workflowDigestSource: input.workflowDigestSource,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: SUBWORKFLOW_REGISTRY_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f66',
			subject: input.packageName,
			tenantId: principal.tenantId,
			data: {
				packageName: input.packageName,
				semver: input.semver,
				visibility: input.visibility,
				pinnedCallersCount: input.pinnedCallersCount,
				ociManifestDigestSha256,
			},
		});

		const payload: SubworkflowPackagePayload = {
			packageName: input.packageName,
			visibility: input.visibility,
			currentSemver: input.semver,
			versionHistory: [input.semver],
			pinnedCallersCount: input.pinnedCallersCount,
			rebacPublishScope: input.rebacPublishScope,
			ociManifestDigestSha256,
			dependencyAlertsEnabled: input.dependencyAlertsEnabled,
			packageStatus: 'published',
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
			featureId: 'R03-F66',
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
	): Promise<readonly FeatureStateRow<SubworkflowPackagePayload>[]> {
		return await this.repo.listByTenant(principal.tenantId, limit, offset);
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<FeatureStateRow<SubworkflowPackagePayload> | null> {
		return await this.repo.findById(principal.tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateSubworkflowPackageInput,
	): Promise<{
		record: FeatureStateRow<SubworkflowPackagePayload> | null;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = UpdateSubworkflowPackageSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(0, Date.now() - startedAt) };
		}

		const current = existing.payload;
		if (
			input.action === 'rollback_callers' &&
			!current.versionHistory.includes(input.targetSemver)
		) {
			throw new SubworkflowRegistryError(
				400,
				'SUBWORKFLOW_ROLLBACK_VERSION_NOT_FOUND',
				`Target rollback version ${input.targetSemver} is not in package history.`,
			);
		}

		const nextHistory =
			input.action === 'publish_version' && !current.versionHistory.includes(input.targetSemver)
				? [...current.versionHistory, input.targetSemver]
				: current.versionHistory;

		const nextStatus: SubworkflowPackagePayload['packageStatus'] =
			input.action === 'rollback_callers'
				? 'rolled_back'
				: input.action === 'archive'
					? 'archived'
					: 'published';

		const cloudEvent = buildCloudEventEnvelope({
			type: SUBWORKFLOW_REGISTRY_EVENT_TYPE,
			source: 'urn:nrj8n:batch14:r03-f66',
			subject: current.packageName,
			tenantId: principal.tenantId,
			data: {
				packageName: current.packageName,
				targetSemver: input.targetSemver,
				action: input.action,
				packageStatus: nextStatus,
			},
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: {
				...current,
				currentSemver: input.targetSemver,
				versionHistory: nextHistory,
				pinnedCallersCount: input.pinnedCallersCount ?? current.pinnedCallersCount,
				packageStatus: nextStatus,
				cloudEvent,
			},
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F66',
				entityId: id,
				action: input.action,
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
				featureId: 'R03-F66',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}
