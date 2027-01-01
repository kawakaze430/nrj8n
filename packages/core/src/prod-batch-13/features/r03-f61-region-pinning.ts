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
import type { PostgresBatch13FeatureRepository } from '../db/batch13-postgres-repository';

export const REGION_PINNING_EVENT_TYPE =
	'com.kestrel.r03.multi_region_data_residency_execution_pinning.v1';

export class RegionPinningError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'RegionPinningError';
	}
}

export const CreateRegionPinSchema = z.object({
	workspaceId: z.string().min(3).max(128),
	pinnedRegion: z.enum(['us', 'eu', 'in']),
	workerRegion: z.enum(['us', 'eu', 'in']),
	journalRegion: z.enum(['us', 'eu', 'in']),
	complianceRegime: z.enum(['gdpr', 'dpdp', 'fedramp', 'soc2']).default('gdpr'),
	natsQueuePrefix: z.string().min(3).max(64).default('r03.regional'),
	payloadBytesProcessed: z.number().int().min(1).max(10_000_000_000).default(65536),
});

export const UpdateRegionPinSchema = z.object({
	version: z.number().int().min(1),
	workerRegion: z.enum(['us', 'eu', 'in']).optional(),
	journalRegion: z.enum(['us', 'eu', 'in']).optional(),
	policyStatus: z.enum(['enforced', 'audited', 'archived']),
});

export type CreateRegionPinInput = z.infer<typeof CreateRegionPinSchema>;
export type UpdateRegionPinInput = z.infer<typeof UpdateRegionPinSchema>;

export interface RegionPinPayload {
	workspaceId: string;
	pinnedRegion: 'us' | 'eu' | 'in';
	workerRegion: 'us' | 'eu' | 'in';
	journalRegion: 'us' | 'eu' | 'in';
	complianceRegime: 'gdpr' | 'dpdp' | 'fedramp' | 'soc2';
	natsQueueName: string;
	payloadBytesProcessed: number;
	crossBorderBytes: 0;
	policyStatus: 'enforced' | 'audited' | 'archived';
	egressAuditDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class RegionPinningService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch13FeatureRepository<RegionPinPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateRegionPinInput,
	): Promise<{
		record: FeatureStateRow<RegionPinPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateRegionPinSchema.parse(rawInput);

		if (input.workerRegion !== input.pinnedRegion || input.journalRegion !== input.pinnedRegion) {
			throw new RegionPinningError(
				403,
				'CROSS_BORDER_EGRESS_FORBIDDEN',
				`Cross-border transit blocked: pinnedRegion=${input.pinnedRegion}, workerRegion=${input.workerRegion}, journalRegion=${input.journalRegion}.`,
			);
		}

		const natsQueueName = `${input.natsQueuePrefix}.${input.pinnedRegion}.${input.workspaceId}`;
		const { result: egressAuditDigestSha256, degradedFallbackUsed } =
			await this.circuitBreaker.execute(
				async () =>
					sha256Canonical({
						tenantId: principal.tenantId,
						workspaceId: input.workspaceId,
						pinnedRegion: input.pinnedRegion,
						natsQueueName,
						crossBorderBytes: 0,
					}),
				() =>
					sha256Canonical({
						tenantId: principal.tenantId,
						workspaceId: input.workspaceId,
						pinnedRegion: input.pinnedRegion,
						crossBorderBytes: 0,
					}),
			);

		const cloudEvent = buildCloudEventEnvelope({
			type: REGION_PINNING_EVENT_TYPE,
			source: `/tenants/${principal.tenantId}/region-pin/${input.pinnedRegion}`,
			subject: input.workspaceId,
			tenantId: principal.tenantId,
			data: {
				workspaceId: input.workspaceId,
				pinnedRegion: input.pinnedRegion,
				complianceRegime: input.complianceRegime,
				crossBorderBytes: 0,
				egressAuditDigestSha256,
			},
		});

		const payload: RegionPinPayload = {
			workspaceId: input.workspaceId,
			pinnedRegion: input.pinnedRegion,
			workerRegion: input.workerRegion,
			journalRegion: input.journalRegion,
			complianceRegime: input.complianceRegime,
			natsQueueName,
			payloadBytesProcessed: input.payloadBytesProcessed,
			crossBorderBytes: 0,
			policyStatus: 'enforced',
			egressAuditDigestSha256,
			degradedFallbackUsed,
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(1, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F61',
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
	): Promise<ReadonlyArray<FeatureStateRow<RegionPinPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<RegionPinPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateRegionPinInput,
	): Promise<{ record: FeatureStateRow<RegionPinPayload> | null; latencyMs: number }> {
		const startedAt = Date.now();
		const input = UpdateRegionPinSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(1, Date.now() - startedAt) };
		}

		const nextWorker = input.workerRegion ?? existing.payload.workerRegion;
		const nextJournal = input.journalRegion ?? existing.payload.journalRegion;
		if (
			nextWorker !== existing.payload.pinnedRegion ||
			nextJournal !== existing.payload.pinnedRegion
		) {
			throw new RegionPinningError(
				403,
				'CROSS_BORDER_EGRESS_FORBIDDEN',
				`Cannot move worker/journal outside pinned region '${existing.payload.pinnedRegion}'.`,
			);
		}

		const nextPayload: RegionPinPayload = {
			...existing.payload,
			workerRegion: nextWorker,
			journalRegion: nextJournal,
			policyStatus: input.policyStatus,
			cloudEvent: buildCloudEventEnvelope({
				type: REGION_PINNING_EVENT_TYPE,
				source: `/tenants/${principal.tenantId}/region-pin/${existing.payload.pinnedRegion}`,
				subject: existing.payload.workspaceId,
				tenantId: principal.tenantId,
				data: { policyStatus: input.policyStatus, crossBorderBytes: 0 },
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});

		const latencyMs = Math.max(1, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F61',
				entityId: id,
				action: 'update',
				latencyMs,
			});
		}
		return { record: updated, latencyMs };
	}

	async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(1, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F61',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
