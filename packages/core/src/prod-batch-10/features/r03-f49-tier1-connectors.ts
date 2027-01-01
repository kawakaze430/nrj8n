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
import type { PostgresBatch10FeatureRepository } from '../db/batch10-postgres-repository';

export const TIER1_CONNECTOR_EVENT_TYPE =
	'com.kestrel.r03.tier1_certified_connector_matrix_health_telemetry.v1';

export const TIER1_CERTIFIED_CONNECTORS = [
	'salesforce',
	'hubspot',
	'stripe',
	'slack',
	'github',
	'linear',
	'jira',
	'postgres',
	'snowflake',
	'netsuite',
] as const;

export class Tier1ConnectorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'Tier1ConnectorError';
	}
}

export const CreateTier1ConnectorSchema = z.object({
	connectorId: z.string().min(2).max(64),
	tier: z.enum(['tier-1', 'mcp-http']).default('tier-1'),
	contractPassRate: z.number().min(0).max(1).default(0.9995),
	rateLimitRemaining: z.number().int().min(0).max(1000000).default(4500),
	upstreamLatencyMs: z.number().min(1).max(10000).default(85),
	apiVersion: z.string().min(1).max(32).default('2026-10'),
});

export const UpdateTier1ConnectorSchema = z.object({
	version: z.number().int().min(1),
	contractPassRate: z.number().min(0).max(1).optional(),
	rateLimitRemaining: z.number().int().min(0).max(1000000).optional(),
	healthState: z.enum(['healthy', 'degraded', 'rate-limited', 'deprecated-to-mcp']).optional(),
});

export type CreateTier1ConnectorInput = z.infer<typeof CreateTier1ConnectorSchema>;
export type UpdateTier1ConnectorInput = z.infer<typeof UpdateTier1ConnectorSchema>;

export interface Tier1ConnectorPayload {
	connectorId: string;
	tier: 'tier-1' | 'mcp-http';
	contractPassRate: number;
	rateLimitRemaining: number;
	upstreamLatencyMs: number;
	apiVersion: string;
	slaTargetMet: boolean;
	healthState: 'healthy' | 'degraded' | 'rate-limited' | 'deprecated-to-mcp';
	contractDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type ProbeConnectorFn = (params: {
	connectorId: string;
}) => Promise<{ contractPassRate: number; upstreamLatencyMs: number }>;

const CERTIFIED_CONNECTOR_SET: ReadonlySet<string> = new Set(TIER1_CERTIFIED_CONNECTORS);

export class Tier1ConnectorService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch10FeatureRepository<Tier1ConnectorPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly probeConnectorFn?: ProbeConnectorFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateTier1ConnectorInput,
	): Promise<{
		record: FeatureStateRow<Tier1ConnectorPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateTier1ConnectorSchema.parse(rawInput);

		if (input.tier === 'tier-1' && !CERTIFIED_CONNECTOR_SET.has(input.connectorId)) {
			throw new Tier1ConnectorError(
				400,
				'UNSUPPORTED_TIER1_CONNECTOR',
				`Connector '${input.connectorId}' is not in the Tier-1 certified connector matrix.`,
			);
		}

		const { result: probed, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			contractPassRate: number;
			upstreamLatencyMs: number;
		}>(
			async () => {
				if (this.probeConnectorFn) {
					return await this.probeConnectorFn({ connectorId: input.connectorId });
				}
				return {
					contractPassRate: input.contractPassRate,
					upstreamLatencyMs: input.upstreamLatencyMs,
				};
			},
			() => ({
				contractPassRate: input.contractPassRate,
				upstreamLatencyMs: input.upstreamLatencyMs,
			}),
		);

		const slaTargetMet = probed.contractPassRate >= 0.999;
		const healthState: Tier1ConnectorPayload['healthState'] = degradedFallbackUsed
			? 'degraded'
			: input.rateLimitRemaining === 0
				? 'rate-limited'
				: probed.contractPassRate < 0.999
					? 'degraded'
					: 'healthy';

		const contractDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			connectorId: input.connectorId,
			tier: input.tier,
			apiVersion: input.apiVersion,
			contractPassRate: probed.contractPassRate,
			rateLimitRemaining: input.rateLimitRemaining,
			upstreamLatencyMs: probed.upstreamLatencyMs,
			healthState,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: TIER1_CONNECTOR_EVENT_TYPE,
			source: '/nrj8n/connectors/tier1-matrix',
			subject: input.connectorId,
			tenantId: principal.tenantId,
			data: {
				connectorId: input.connectorId,
				tier: input.tier,
				contractPassRate: probed.contractPassRate,
				rateLimitRemaining: input.rateLimitRemaining,
				slaTargetMet,
				healthState,
				degradedFallbackUsed,
			},
		});

		const payload: Tier1ConnectorPayload = {
			connectorId: input.connectorId,
			tier: input.tier,
			contractPassRate: probed.contractPassRate,
			rateLimitRemaining: input.rateLimitRemaining,
			upstreamLatencyMs: probed.upstreamLatencyMs,
			apiVersion: input.apiVersion,
			slaTargetMet,
			healthState,
			contractDigestSha256,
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
				featureId: 'R03-F49',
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
	): Promise<ReadonlyArray<FeatureStateRow<Tier1ConnectorPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<Tier1ConnectorPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateTier1ConnectorInput,
	): Promise<{ record: FeatureStateRow<Tier1ConnectorPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateTier1ConnectorSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextPassRate = input.contractPassRate ?? existing.payload.contractPassRate;
		const nextRateLimit = input.rateLimitRemaining ?? existing.payload.rateLimitRemaining;
		const slaTargetMet = nextPassRate >= 0.999;
		const derivedHealthState: Tier1ConnectorPayload['healthState'] =
			nextRateLimit === 0 ? 'rate-limited' : nextPassRate < 0.999 ? 'degraded' : 'healthy';
		const nextHealthState = input.healthState ?? derivedHealthState;

		const nextPayload: Tier1ConnectorPayload = {
			...existing.payload,
			contractPassRate: nextPassRate,
			rateLimitRemaining: nextRateLimit,
			slaTargetMet,
			healthState: nextHealthState,
			contractDigestSha256: sha256Canonical({
				prev: existing.payload.contractDigestSha256,
				contractPassRate: nextPassRate,
				rateLimitRemaining: nextRateLimit,
				healthState: nextHealthState,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: TIER1_CONNECTOR_EVENT_TYPE,
				source: '/nrj8n/connectors/tier1-matrix',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					contractPassRate: nextPassRate,
					rateLimitRemaining: nextRateLimit,
					slaTargetMet,
					healthState: nextHealthState,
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
			featureId: 'R03-F49',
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
				featureId: 'R03-F49',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
