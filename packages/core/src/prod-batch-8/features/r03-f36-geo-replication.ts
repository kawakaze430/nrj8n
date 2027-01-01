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
import type { PostgresBatch8FeatureRepository } from '../db/batch8-postgres-repository';

export const GEO_REPLICATION_EVENT_TYPE =
	'com.kestrel.r03.active_active_multi_region_geo_replication.v1';

const RegionCodeSchema = z.enum([
	'us-east-1',
	'us-west-2',
	'eu-central-1',
	'ap-south-1',
	'ap-northeast-1',
]);

export type RegionCode = z.infer<typeof RegionCodeSchema>;

export class GeoReplicationError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'GeoReplicationError';
	}
}

export const CreateGeoReplicationSchema = z.object({
	homeRegion: RegionCodeSchema,
	activeRegions: z.array(RegionCodeSchema).min(2).max(5),
	geoDnsHostname: z.string().min(4).max(253),
	replicationEpoch: z.number().int().min(1).default(1),
	conflictPolicy: z.enum(['crdt-lww', 'home-region-wins']).default('crdt-lww'),
	simulatedEdgeTtfbMs: z.number().min(1).max(2000).default(42),
});

export const UpdateGeoReplicationSchema = z.object({
	version: z.number().int().min(1),
	replicationEpoch: z.number().int().min(1),
	activeRegions: z.array(RegionCodeSchema).min(1).max(5).optional(),
	conflictPolicy: z.enum(['crdt-lww', 'home-region-wins']).optional(),
});

export type CreateGeoReplicationInput = z.infer<typeof CreateGeoReplicationSchema>;
export type UpdateGeoReplicationInput = z.infer<typeof UpdateGeoReplicationSchema>;

export interface GeoReplicationPayload {
	homeRegion: RegionCode;
	activeRegions: ReadonlyArray<RegionCode>;
	geoDnsHostname: string;
	replicationEpoch: number;
	conflictPolicy: 'crdt-lww' | 'home-region-wins';
	routingTableSha256: string;
	edgeTtfbMs: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type ProbeGeoRoutingFn = (params: {
	homeRegion: RegionCode;
	activeRegions: ReadonlyArray<RegionCode>;
}) => Promise<{ edgeTtfbMs: number }>;

export function validateRegionTopology(
	homeRegion: RegionCode,
	activeRegions: ReadonlyArray<RegionCode>,
): ReadonlyArray<RegionCode> {
	const unique = Array.from(new Set(activeRegions));
	if (unique.length !== activeRegions.length) {
		throw new GeoReplicationError(
			400,
			'DUPLICATE_ACTIVE_REGION',
			'Active regions list must not contain duplicate region codes.',
		);
	}
	if (!unique.includes(homeRegion)) {
		throw new GeoReplicationError(
			400,
			'HOME_REGION_NOT_IN_ACTIVE_SET',
			`Home region '${homeRegion}' must be included in activeRegions.`,
		);
	}
	return unique;
}

export class GeoReplicationService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch8FeatureRepository<GeoReplicationPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly probeGeoRoutingFn?: ProbeGeoRoutingFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateGeoReplicationInput,
	): Promise<{
		record: FeatureStateRow<GeoReplicationPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateGeoReplicationSchema.parse(rawInput);
		const validatedRegions = validateRegionTopology(input.homeRegion, input.activeRegions);

		const { result: probeOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			edgeTtfbMs: number;
			activeRegions: ReadonlyArray<RegionCode>;
		}>(
			async () => {
				if (this.probeGeoRoutingFn) {
					const res = await this.probeGeoRoutingFn({
						homeRegion: input.homeRegion,
						activeRegions: validatedRegions,
					});
					return { edgeTtfbMs: res.edgeTtfbMs, activeRegions: validatedRegions };
				}
				return { edgeTtfbMs: input.simulatedEdgeTtfbMs, activeRegions: validatedRegions };
			},
			() => ({
				edgeTtfbMs: 65,
				activeRegions: [input.homeRegion],
			}),
		);

		const routingTableSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			homeRegion: input.homeRegion,
			activeRegions: [...probeOutcome.activeRegions].sort(),
			geoDnsHostname: input.geoDnsHostname,
			replicationEpoch: input.replicationEpoch,
		});

		const slaTargetMet = probeOutcome.edgeTtfbMs < 80;
		const cloudEvent = buildCloudEventEnvelope({
			type: GEO_REPLICATION_EVENT_TYPE,
			source: '/nrj8n/infra/multi-region',
			subject: `${input.homeRegion}:${input.geoDnsHostname}`,
			tenantId: principal.tenantId,
			data: {
				homeRegion: input.homeRegion,
				activeRegions: probeOutcome.activeRegions,
				edgeTtfbMs: probeOutcome.edgeTtfbMs,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: GeoReplicationPayload = {
			homeRegion: input.homeRegion,
			activeRegions: probeOutcome.activeRegions,
			geoDnsHostname: input.geoDnsHostname,
			replicationEpoch: input.replicationEpoch,
			conflictPolicy: input.conflictPolicy,
			routingTableSha256,
			edgeTtfbMs: probeOutcome.edgeTtfbMs,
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
				featureId: 'R03-F36',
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
	): Promise<ReadonlyArray<FeatureStateRow<GeoReplicationPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<GeoReplicationPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateGeoReplicationInput,
	): Promise<{ record: FeatureStateRow<GeoReplicationPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateGeoReplicationSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		if (input.replicationEpoch < existing.payload.replicationEpoch) {
			throw new GeoReplicationError(
				409,
				'REPLICATION_EPOCH_REGRESSION',
				`Replication epoch ${input.replicationEpoch} cannot regress below ${existing.payload.replicationEpoch}.`,
			);
		}

		const nextRegions = input.activeRegions
			? validateRegionTopology(existing.payload.homeRegion, input.activeRegions)
			: existing.payload.activeRegions;

		const nextPayload: GeoReplicationPayload = {
			...existing.payload,
			activeRegions: nextRegions,
			replicationEpoch: input.replicationEpoch,
			conflictPolicy: input.conflictPolicy ?? existing.payload.conflictPolicy,
			routingTableSha256: sha256Canonical({
				tenantId: principal.tenantId,
				homeRegion: existing.payload.homeRegion,
				activeRegions: [...nextRegions].sort(),
				geoDnsHostname: existing.payload.geoDnsHostname,
				replicationEpoch: input.replicationEpoch,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: GEO_REPLICATION_EVENT_TYPE,
				source: '/nrj8n/infra/multi-region',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					replicationEpoch: input.replicationEpoch,
					activeRegions: nextRegions,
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
			featureId: 'R03-F36',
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
				featureId: 'R03-F36',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
