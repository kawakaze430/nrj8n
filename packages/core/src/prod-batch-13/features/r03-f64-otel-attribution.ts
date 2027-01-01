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

export const OTEL_ATTRIBUTION_EVENT_TYPE =
	'com.kestrel.r03.end_to_end_opentelemetry_r07_cost_latency_attribution.v1';

const TRACEPARENT_REGEX = /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/;

export class OtelAttributionError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'OtelAttributionError';
	}
}

export const CreateOtelAttributionSchema = z.object({
	workflowId: z.string().min(3).max(128),
	department: z.string().min(2).max(64).default('engineering'),
	traceparent: z.string().min(10).max(128),
	spans: z
		.array(
			z.object({
				nodeId: z.string().min(1).max(64),
				service: z.enum(['r03_worker', 'r38_llm', 'downstream_api', 'r07_posthog']),
				latencyMs: z.number().nonnegative().max(600000),
				costUsd: z.number().nonnegative().max(10000),
			}),
		)
		.min(1)
		.max(100),
});

export const UpdateOtelAttributionSchema = z.object({
	version: z.number().int().min(1),
	exportStatus: z.enum(['exported_r07', 'archived']),
});

export type CreateOtelAttributionInput = z.infer<typeof CreateOtelAttributionSchema>;
export type UpdateOtelAttributionInput = z.infer<typeof UpdateOtelAttributionSchema>;

export interface OtelSpanItem {
	nodeId: string;
	service: 'r03_worker' | 'r38_llm' | 'downstream_api' | 'r07_posthog';
	latencyMs: number;
	costUsd: number;
}

export interface OtelAttributionPayload {
	workflowId: string;
	department: string;
	traceparent: string;
	spans: ReadonlyArray<OtelSpanItem>;
	totalLatencyMs: number;
	totalCostUsd: number;
	llmCostUsd: number;
	bottleneckNodeId: string;
	traceContinuityPercent: 100;
	exportStatus: 'pending' | 'exported_r07' | 'archived';
	telemetryDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

function roundUsd(value: number): number {
	return Math.round(value * 1_000_000) / 1_000_000;
}

export class OtelAttributionService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch13FeatureRepository<OtelAttributionPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateOtelAttributionInput,
	): Promise<{
		record: FeatureStateRow<OtelAttributionPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateOtelAttributionSchema.parse(rawInput);

		if (!TRACEPARENT_REGEX.test(input.traceparent)) {
			throw new OtelAttributionError(
				400,
				'OTEL_INVALID_TRACEPARENT',
				`Invalid W3C traceparent format for workflow ${input.workflowId}. Expected 00-<32hex>-<16hex>-<2hex>.`,
			);
		}

		const computeAttribution = () => {
			let totalLatencyMs = 0;
			let rawTotalCostUsd = 0;
			let rawLlmCostUsd = 0;
			let bottleneckNodeId = '';
			let maxLatencyMs = -1;

			for (const span of input.spans) {
				totalLatencyMs += span.latencyMs;
				rawTotalCostUsd += span.costUsd;
				if (span.service === 'r38_llm') {
					rawLlmCostUsd += span.costUsd;
				}
				if (span.latencyMs > maxLatencyMs) {
					maxLatencyMs = span.latencyMs;
					bottleneckNodeId = span.nodeId;
				}
			}

			const totalCostUsd = roundUsd(rawTotalCostUsd);
			const llmCostUsd = roundUsd(rawLlmCostUsd);
			const traceContinuityPercent = 100 as const;
			const exportStatus = 'pending' as const;

			const telemetryDigestSha256 = sha256Canonical({
				workflowId: input.workflowId,
				department: input.department,
				traceparent: input.traceparent,
				spans: input.spans,
				totalLatencyMs,
				totalCostUsd,
				llmCostUsd,
				bottleneckNodeId,
				traceContinuityPercent,
				exportStatus,
			});

			return {
				totalLatencyMs,
				totalCostUsd,
				llmCostUsd,
				bottleneckNodeId,
				traceContinuityPercent,
				exportStatus,
				telemetryDigestSha256,
			};
		};

		const { result: attribution, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => computeAttribution(),
			() => computeAttribution(),
		);

		const cloudEvent = buildCloudEventEnvelope({
			type: OTEL_ATTRIBUTION_EVENT_TYPE,
			source: '/nrj8n/observability/otel-attribution',
			subject: input.workflowId,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				department: input.department,
				traceparent: input.traceparent,
				spanCount: input.spans.length,
				totalLatencyMs: attribution.totalLatencyMs,
				totalCostUsd: attribution.totalCostUsd,
				llmCostUsd: attribution.llmCostUsd,
				bottleneckNodeId: attribution.bottleneckNodeId,
				traceContinuityPercent: attribution.traceContinuityPercent,
				exportStatus: attribution.exportStatus,
				telemetryDigestSha256: attribution.telemetryDigestSha256,
				degradedFallbackUsed,
			},
		});

		const payload: OtelAttributionPayload = {
			workflowId: input.workflowId,
			department: input.department,
			traceparent: input.traceparent,
			spans: input.spans,
			totalLatencyMs: attribution.totalLatencyMs,
			totalCostUsd: attribution.totalCostUsd,
			llmCostUsd: attribution.llmCostUsd,
			bottleneckNodeId: attribution.bottleneckNodeId,
			traceContinuityPercent: attribution.traceContinuityPercent,
			exportStatus: attribution.exportStatus,
			telemetryDigestSha256: attribution.telemetryDigestSha256,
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
				featureId: 'R03-F64',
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
	): Promise<ReadonlyArray<FeatureStateRow<OtelAttributionPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<OtelAttributionPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateOtelAttributionInput,
	): Promise<{ record: FeatureStateRow<OtelAttributionPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateOtelAttributionSchema.parse(rawInput);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextTelemetryDigestSha256 = sha256Canonical({
			workflowId: existing.payload.workflowId,
			department: existing.payload.department,
			traceparent: existing.payload.traceparent,
			spans: existing.payload.spans,
			totalLatencyMs: existing.payload.totalLatencyMs,
			totalCostUsd: existing.payload.totalCostUsd,
			llmCostUsd: existing.payload.llmCostUsd,
			bottleneckNodeId: existing.payload.bottleneckNodeId,
			traceContinuityPercent: existing.payload.traceContinuityPercent,
			exportStatus: input.exportStatus,
		});

		const nextPayload: OtelAttributionPayload = {
			...existing.payload,
			exportStatus: input.exportStatus,
			telemetryDigestSha256: nextTelemetryDigestSha256,
			cloudEvent: buildCloudEventEnvelope({
				type: OTEL_ATTRIBUTION_EVENT_TYPE,
				source: '/nrj8n/observability/otel-attribution',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					workflowId: existing.payload.workflowId,
					department: existing.payload.department,
					traceparent: existing.payload.traceparent,
					totalLatencyMs: existing.payload.totalLatencyMs,
					totalCostUsd: existing.payload.totalCostUsd,
					llmCostUsd: existing.payload.llmCostUsd,
					bottleneckNodeId: existing.payload.bottleneckNodeId,
					traceContinuityPercent: existing.payload.traceContinuityPercent,
					exportStatus: input.exportStatus,
					telemetryDigestSha256: nextTelemetryDigestSha256,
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
			featureId: 'R03-F64',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async remove(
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
				featureId: 'R03-F64',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
