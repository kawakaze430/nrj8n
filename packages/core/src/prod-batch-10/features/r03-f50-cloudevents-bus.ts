import { createHmac, timingSafeEqual } from 'node:crypto';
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

export const PORTFOLIO_BUS_EVENT_TYPE =
	'com.kestrel.r03.unified_cloudevents_portfolio_event_bus.v1';

export const PORTFOLIO_PREFIXES = [
	'meridian.',
	'signet.',
	'kestrel.',
	'sonora.',
	'atelier.',
	'strata.',
	'vitatalent.',
	'aether.',
] as const;

const W3C_TRACEPARENT_REGEX = /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/;
const DISPATCH_SLA_MS = 200;

export class PortfolioBusError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'PortfolioBusError';
	}
}

export const CreatePortfolioEventSchema = z.object({
	eventType: z.string().min(4).max(128),
	sourceRepo: z.string().min(2).max(64),
	traceparent: z.string().min(10).max(128),
	dedupWindowHours: z.number().int().min(1).max(168).default(168),
	dlqRetentionHours: z.number().int().min(1).max(168).default(72),
	payloadSummary: z.record(z.string(), z.unknown()).default({}),
	simulatedDispatchMs: z.number().min(1).max(5000).default(48),
});

export const UpdatePortfolioEventSchema = z.object({
	version: z.number().int().min(1),
	deliveryStatus: z.enum(['dispatched', 'dlq-queued', 'replayed']),
});

export type CreatePortfolioEventInput = z.infer<typeof CreatePortfolioEventSchema>;
export type UpdatePortfolioEventInput = z.infer<typeof UpdatePortfolioEventSchema>;

export interface PortfolioEventPayload {
	eventType: string;
	sourceRepo: string;
	traceparent: string;
	dedupWindowHours: number;
	dlqRetentionHours: number;
	payloadSummary: Record<string, unknown>;
	dispatchLatencyMs: number;
	slaTargetMet: boolean;
	deliveryStatus: 'dispatched' | 'dlq-queued' | 'replayed';
	webhookSignature: string;
	eventDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type PublishJetStreamFn = (params: {
	eventType: string;
	sourceRepo: string;
}) => Promise<{ dispatchLatencyMs: number }>;

export function signPortfolioWebhook(
	eventType: string,
	sourceRepo: string,
	traceparent: string,
	signingSecret: string,
): string {
	return createHmac('sha256', signingSecret)
		.update(`${eventType}:${sourceRepo}:${traceparent}`)
		.digest('hex');
}

export function verifyPortfolioWebhook(
	eventType: string,
	sourceRepo: string,
	traceparent: string,
	providedSig: string,
	signingSecret: string,
): boolean {
	const expected = signPortfolioWebhook(eventType, sourceRepo, traceparent, signingSecret);
	const expectedBuf = Buffer.from(expected, 'utf8');
	const providedBuf = Buffer.from(providedSig, 'utf8');
	if (expectedBuf.length !== providedBuf.length) {
		return false;
	}
	return timingSafeEqual(expectedBuf, providedBuf);
}

export function formatPortfolioBusSseFrame(
	eventName: string,
	data: Record<string, unknown>,
): string {
	return `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
}

export class PortfolioBusService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch10FeatureRepository<PortfolioEventPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly publishJetStreamFn?: PublishJetStreamFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreatePortfolioEventInput,
	): Promise<{
		record: FeatureStateRow<PortfolioEventPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreatePortfolioEventSchema.parse(rawInput);

		const hasValidPrefix = PORTFOLIO_PREFIXES.some((prefix) => input.eventType.startsWith(prefix));
		if (!hasValidPrefix) {
			throw new PortfolioBusError(
				400,
				'INVALID_PORTFOLIO_EVENT_PREFIX',
				`eventType "${input.eventType}" must start with one of: ${PORTFOLIO_PREFIXES.join(', ')}.`,
			);
		}

		if (!W3C_TRACEPARENT_REGEX.test(input.traceparent)) {
			throw new PortfolioBusError(
				400,
				'INVALID_W3C_TRACEPARENT',
				`traceparent "${input.traceparent}" must match W3C format 00-<32-hex>-<16-hex>-<2-hex>.`,
			);
		}

		const { result: published, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			dispatchLatencyMs: number;
		}>(
			async () => {
				if (this.publishJetStreamFn) {
					return await this.publishJetStreamFn({
						eventType: input.eventType,
						sourceRepo: input.sourceRepo,
					});
				}
				return {
					dispatchLatencyMs: input.simulatedDispatchMs,
				};
			},
			() => ({
				dispatchLatencyMs: input.simulatedDispatchMs,
			}),
		);

		const deliveryStatus: 'dispatched' | 'dlq-queued' = degradedFallbackUsed
			? 'dlq-queued'
			: 'dispatched';
		const slaTargetMet = published.dispatchLatencyMs < DISPATCH_SLA_MS;
		const webhookSignature = signPortfolioWebhook(
			input.eventType,
			input.sourceRepo,
			input.traceparent,
			this.signingSecret,
		);

		const eventDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			eventType: input.eventType,
			sourceRepo: input.sourceRepo,
			traceparent: input.traceparent,
			dedupWindowHours: input.dedupWindowHours,
			dlqRetentionHours: input.dlqRetentionHours,
			dispatchLatencyMs: published.dispatchLatencyMs,
			deliveryStatus,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: PORTFOLIO_BUS_EVENT_TYPE,
			source: `/nrj8n/portfolio-bus/${input.sourceRepo}`,
			subject: input.eventType,
			tenantId: principal.tenantId,
			data: {
				eventType: input.eventType,
				sourceRepo: input.sourceRepo,
				traceparent: input.traceparent,
				dispatchLatencyMs: published.dispatchLatencyMs,
				slaTargetMet,
				deliveryStatus,
				degradedFallbackUsed,
			},
		});

		const payload: PortfolioEventPayload = {
			eventType: input.eventType,
			sourceRepo: input.sourceRepo,
			traceparent: input.traceparent,
			dedupWindowHours: input.dedupWindowHours,
			dlqRetentionHours: input.dlqRetentionHours,
			payloadSummary: input.payloadSummary,
			dispatchLatencyMs: published.dispatchLatencyMs,
			slaTargetMet,
			deliveryStatus,
			webhookSignature,
			eventDigestSha256,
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
				featureId: 'R03-F50',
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
	): Promise<ReadonlyArray<FeatureStateRow<PortfolioEventPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<PortfolioEventPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdatePortfolioEventInput,
	): Promise<{ record: FeatureStateRow<PortfolioEventPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdatePortfolioEventSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextPayload: PortfolioEventPayload = {
			...existing.payload,
			deliveryStatus: input.deliveryStatus,
			eventDigestSha256: sha256Canonical({
				prev: existing.payload.eventDigestSha256,
				deliveryStatus: input.deliveryStatus,
			}),
			cloudEvent: buildCloudEventEnvelope({
				type: PORTFOLIO_BUS_EVENT_TYPE,
				source: `/nrj8n/portfolio-bus/${existing.payload.sourceRepo}`,
				subject: id,
				tenantId: principal.tenantId,
				data: {
					eventType: existing.payload.eventType,
					deliveryStatus: input.deliveryStatus,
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
			featureId: 'R03-F50',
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
				featureId: 'R03-F50',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
