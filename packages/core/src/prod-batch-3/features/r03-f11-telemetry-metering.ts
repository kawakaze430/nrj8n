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
import type { PostgresBatch3FeatureRepository } from '../db/batch3-postgres-repository';

/**
 * R03-F11 — R07 Telemetry, Error & Usage Metering Hook
 * - OpenTelemetry trace/span normalization with server-measured latency
 * - Metering unit rollup & [SES-2] circuit-broken sink with local retention fallback
 */

export const TELEMETRY_EVENT_TYPE =
	'com.kestrel.r03.r07_telemetry_error_usage_metering_hook.v1' as const;

export const CreateTelemetryEventSchema = z.object({
	traceId: z.string().min(8).max(128),
	spanName: z.string().min(1).max(200),
	severity: z.enum(['info', 'warn', 'error', 'critical']).default('info'),
	meteredUnits: z.number().min(0).max(1_000_000).default(1),
	unitKind: z.enum(['exec', 'tokens', 'bytes', 'api_call']).default('exec'),
	errorCode: z.string().max(120).optional(),
	attributes: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).default({}),
});

export const UpdateTelemetryEventSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['ingested', 'exported', 'acknowledged', 'suppressed']),
	errorCode: z.string().max(120).optional(),
});

export type CreateTelemetryEventInput = z.input<typeof CreateTelemetryEventSchema>;
export type UpdateTelemetryEventInput = z.input<typeof UpdateTelemetryEventSchema>;

export interface TelemetryMeteringPayload {
	readonly traceId: string;
	readonly spanName: string;
	readonly severity: 'info' | 'warn' | 'error' | 'critical';
	readonly meteredUnits: number;
	readonly unitKind: 'exec' | 'tokens' | 'bytes' | 'api_call';
	readonly errorCode?: string;
	readonly attributes: Record<string, string | number | boolean>;
	readonly ingestLatencyMs: number;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class TelemetryMeteringService {
	private readonly repo: PostgresBatch3FeatureRepository<TelemetryMeteringPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly otelExportFn?: (event: TelemetryMeteringPayload) => Promise<void>;

	constructor(params: {
		repo: PostgresBatch3FeatureRepository<TelemetryMeteringPayload>;
		ledger: PostgresUsageLedgerRepository;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		otelExportFn?: (event: TelemetryMeteringPayload) => Promise<void>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.otelExportFn = params.otelExportFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateTelemetryEventInput,
	): Promise<{
		record: FeatureStateRow<TelemetryMeteringPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		const input = CreateTelemetryEventSchema.parse(rawInput);

		const cloudEvent = buildCloudEventEnvelope({
			type: TELEMETRY_EVENT_TYPE,
			source: '/nrj8n/observability/r07-telemetry',
			subject: input.traceId,
			tenantId: principal.tenantId,
			data: {
				traceId: input.traceId,
				spanName: input.spanName,
				severity: input.severity,
				meteredUnits: input.meteredUnits,
				unitKind: input.unitKind,
			},
		});

		const basePayload: TelemetryMeteringPayload = {
			traceId: input.traceId,
			spanName: input.spanName,
			severity: input.severity,
			meteredUnits: input.meteredUnits,
			unitKind: input.unitKind,
			errorCode: input.errorCode,
			attributes: input.attributes,
			ingestLatencyMs: Math.max(0, Date.now() - startMs),
			cloudEvent,
			degradedFallbackUsed: false,
		};

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				if (this.otelExportFn) {
					await this.otelExportFn(basePayload);
				}
				return 'exported';
			},
			() => 'buffered-local',
		);

		const payload: TelemetryMeteringPayload = {
			...basePayload,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			traceId: input.traceId,
			meteredUnits: input.meteredUnits,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: degradedFallbackUsed ? 'ingested' : 'exported',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F11',
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return { record, deduplicated, degradedFallbackUsed };
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<TelemetryMeteringPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<TelemetryMeteringPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateTelemetryEventInput,
	): Promise<FeatureStateRow<TelemetryMeteringPayload> | null> {
		const startMs = Date.now();
		const input = UpdateTelemetryEventSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const nextPayload: TelemetryMeteringPayload = {
			...existing.payload,
			errorCode: input.errorCode ?? existing.payload.errorCode,
		};

		const auditChecksum = sha256Canonical({
			id,
			tenantId: principal.tenantId,
			status: input.status,
			version: input.version + 1,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.status,
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F11',
			entityId: id,
			action: 'update',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return updated;
	}

	public async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startMs = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F11',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startMs),
			});
		}
		return deleted;
	}
}
