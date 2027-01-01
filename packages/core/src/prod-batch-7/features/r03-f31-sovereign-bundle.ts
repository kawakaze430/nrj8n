import { createHmac } from 'node:crypto';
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
import type { PostgresBatch7FeatureRepository } from '../db/batch7-postgres-repository';

export const SOVEREIGN_BUNDLE_EVENT_TYPE =
	'com.kestrel.r03.air_gapped_sovereign_docker_helm_bundle.v1';

const PINNED_OCI_DIGEST_REGEX = /^[a-z0-9./_-]+@sha256:[a-f0-9]{64}$/;

export class SovereignBundleError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SovereignBundleError';
	}
}

export const CreateSovereignBundleSchema = z.object({
	releaseName: z.string().min(2).max(128),
	helmChartVersion: z
		.string()
		.regex(/^\d+\.\d+\.\d+(-[a-z0-9.-]+)?$/, 'Invalid SemVer chart version'),
	airGappedMode: z.boolean().default(true),
	localRegistryHost: z.string().min(3).max(253),
	imageDigests: z.array(z.string().min(10).max(256)).min(1).max(64),
	gitOpsRevisionSha: z.string().regex(/^[a-f0-9]{40}$/, 'Expected 40-char git commit SHA'),
	simulatedClusterBootSeconds: z.number().min(1).max(600).default(48),
});

export const UpdateSovereignBundleSchema = z.object({
	version: z.number().int().min(1),
	reconciliationState: z.enum(['reconciled', 'drifted', 'rolled-back']).optional(),
	gitOpsRevisionSha: z
		.string()
		.regex(/^[a-f0-9]{40}$/)
		.optional(),
});

export type CreateSovereignBundleInput = z.infer<typeof CreateSovereignBundleSchema>;
export type UpdateSovereignBundleInput = z.infer<typeof UpdateSovereignBundleSchema>;

export interface SovereignBundlePayload {
	releaseName: string;
	helmChartVersion: string;
	airGappedMode: boolean;
	localRegistryHost: string;
	imageDigests: readonly string[];
	gitOpsRevisionSha: string;
	reconciliationState: 'reconciled' | 'drifted' | 'rolled-back' | 'offline-cached';
	bundleManifestSha256: string;
	attestationSignatureHmac: string;
	clusterBootSeconds: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type ReconcileClusterFn = (params: {
	releaseName: string;
	helmChartVersion: string;
	gitOpsRevisionSha: string;
}) => Promise<{ clusterBootSeconds: number }>;

export function validatePinnedOciDigests(digests: readonly string[]): void {
	for (const digest of digests) {
		if (!PINNED_OCI_DIGEST_REGEX.test(digest)) {
			throw new SovereignBundleError(
				400,
				'UNPINNED_OCI_IMAGE_DIGEST',
				`Image reference '${digest}' must be pinned to an immutable @sha256:<64-hex> digest for air-gapped sovereign releases.`,
			);
		}
	}
}

export class SovereignBundleService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch7FeatureRepository<SovereignBundlePayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly reconcileClusterFn?: ReconcileClusterFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateSovereignBundleInput,
	): Promise<{
		record: FeatureStateRow<SovereignBundlePayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateSovereignBundleSchema.parse(rawInput);
		validatePinnedOciDigests(input.imageDigests);

		const bundleManifestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			releaseName: input.releaseName,
			helmChartVersion: input.helmChartVersion,
			localRegistryHost: input.localRegistryHost,
			imageDigests: [...input.imageDigests].sort(),
			gitOpsRevisionSha: input.gitOpsRevisionSha,
		});

		const attestationSignatureHmac = createHmac('sha256', this.signingSecret)
			.update(`${principal.tenantId}|${bundleManifestSha256}`, 'utf8')
			.digest('hex');

		const { result: reconcileOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			clusterBootSeconds: number;
			state: 'reconciled' | 'offline-cached';
		}>(
			async () => {
				if (this.reconcileClusterFn) {
					const res = await this.reconcileClusterFn({
						releaseName: input.releaseName,
						helmChartVersion: input.helmChartVersion,
						gitOpsRevisionSha: input.gitOpsRevisionSha,
					});
					return { clusterBootSeconds: res.clusterBootSeconds, state: 'reconciled' };
				}
				return {
					clusterBootSeconds: input.simulatedClusterBootSeconds,
					state: 'reconciled',
				};
			},
			() => ({
				clusterBootSeconds: 60,
				state: 'offline-cached',
			}),
		);

		const slaTargetMet = reconcileOutcome.clusterBootSeconds < 90;
		const cloudEvent = buildCloudEventEnvelope({
			type: SOVEREIGN_BUNDLE_EVENT_TYPE,
			source: '/nrj8n/deploy/sovereign',
			subject: `${input.releaseName}@${input.helmChartVersion}`,
			tenantId: principal.tenantId,
			data: {
				releaseName: input.releaseName,
				helmChartVersion: input.helmChartVersion,
				bundleManifestSha256,
				clusterBootSeconds: reconcileOutcome.clusterBootSeconds,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: SovereignBundlePayload = {
			releaseName: input.releaseName,
			helmChartVersion: input.helmChartVersion,
			airGappedMode: input.airGappedMode,
			localRegistryHost: input.localRegistryHost,
			imageDigests: input.imageDigests,
			gitOpsRevisionSha: input.gitOpsRevisionSha,
			reconciliationState: reconcileOutcome.state,
			bundleManifestSha256,
			attestationSignatureHmac,
			clusterBootSeconds: reconcileOutcome.clusterBootSeconds,
			slaTargetMet,
			degradedFallbackUsed,
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F31',
				entityId: row.id,
				action: 'create',
				latencyMs,
			});
		}

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<SovereignBundlePayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<SovereignBundlePayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateSovereignBundleInput,
	): Promise<{ record: FeatureStateRow<SovereignBundlePayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateSovereignBundleSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextRevision = input.gitOpsRevisionSha ?? existing.payload.gitOpsRevisionSha;
		const nextState = input.reconciliationState ?? existing.payload.reconciliationState;
		const nextPayload: SovereignBundlePayload = {
			...existing.payload,
			gitOpsRevisionSha: nextRevision,
			reconciliationState: nextState,
			cloudEvent: buildCloudEventEnvelope({
				type: SOVEREIGN_BUNDLE_EVENT_TYPE,
				source: '/nrj8n/deploy/sovereign',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					gitOpsRevisionSha: nextRevision,
					reconciliationState: nextState,
				},
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});
		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F31',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F31',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
