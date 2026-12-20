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
import type { PostgresBatch4FeatureRepository } from '../db/batch4-postgres-repository';

export const STRIPE_BILLING_EVENT_TYPE =
	'com.kestrel.r03.stripe_usage_metering_self_serve_billing.v1' as const;

export const CreateBillingMeterSchema = z.object({
	subscriptionId: z.string().trim().min(3).max(128),
	planTier: z.enum(['free', 'pro', 'team', 'enterprise']),
	meteredUnits: z.number().int().min(0).max(10_000_000),
	unitPriceCents: z.number().int().min(0).max(100_000),
	currency: z.enum(['usd', 'eur', 'gbp']).default('usd'),
	billingPeriod: z.string().regex(/^\d{4}-\d{2}$/, 'billingPeriod must be YYYY-MM'),
});

export const UpdateBillingMeterSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['metered', 'invoiced', 'paid', 'past_due', 'voided']),
	meteredUnits: z.number().int().min(0).max(10_000_000).optional(),
});

export class StripeBillingError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(message: string, statusCode = 400, code = 'STRIPE_BILLING_ERROR') {
		super(message);
		this.name = 'StripeBillingError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

export function verifyStripeWebhookSignature(
	payload: string,
	signatureHex: string,
	webhookSecret: string,
): boolean {
	if (!webhookSecret || !signatureHex || !/^[0-9a-fA-F]+$/.test(signatureHex)) {
		return false;
	}
	const expectedHex = createHmac('sha256', webhookSecret).update(payload, 'utf8').digest('hex');
	const expectedBuffer = Buffer.from(expectedHex, 'hex');
	const providedBuffer = Buffer.from(signatureHex, 'hex');
	if (expectedBuffer.length !== providedBuffer.length) {
		return false;
	}
	return timingSafeEqual(expectedBuffer, providedBuffer);
}

export interface StripeBillingPayload {
	readonly subscriptionId: string;
	readonly planTier: 'free' | 'pro' | 'team' | 'enterprise';
	readonly meteredUnits: number;
	readonly unitPriceCents: number;
	readonly totalAmountCents: number;
	readonly currency: 'usd' | 'eur' | 'gbp';
	readonly billingPeriod: string;
	readonly invoiceDigestSha256: string;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class StripeBillingService {
	private readonly repo: PostgresBatch4FeatureRepository<StripeBillingPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly stripeSyncFn?: (subscriptionId: string, amountCents: number) => Promise<void>;

	constructor(
		repo: PostgresBatch4FeatureRepository<StripeBillingPayload>,
		ledger: PostgresUsageLedgerRepository,
		options?: {
			circuitBreaker?: SlidingWindowCircuitBreaker;
			stripeSyncFn?: (subscriptionId: string, amountCents: number) => Promise<void>;
		},
	) {
		this.repo = repo;
		this.ledger = ledger;
		this.circuitBreaker = options?.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.stripeSyncFn = options?.stripeSyncFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: unknown,
	): Promise<{ record: FeatureStateRow<StripeBillingPayload>; deduplicated: boolean }> {
		const startedAt = Date.now();
		const normalizedKey = idempotencyKey.trim();
		if (normalizedKey.length === 0) {
			throw new StripeBillingError('idempotencyKey must be non-empty.', 400, 'INVALID_IDEMPOTENCY');
		}

		const parsed = CreateBillingMeterSchema.safeParse(rawInput);
		if (!parsed.success) {
			const detail = parsed.error.issues.map((issue) => issue.message).join('; ');
			throw new StripeBillingError(
				detail || 'Invalid billing meter payload.',
				400,
				'INVALID_INPUT',
			);
		}

		const input = parsed.data;
		const totalAmountCents = input.meteredUnits * input.unitPriceCents;

		const syncOutcome = await this.circuitBreaker.execute<boolean>(
			async () => {
				if (this.stripeSyncFn) {
					await this.stripeSyncFn(input.subscriptionId, totalAmountCents);
				}
				return true;
			},
			() => false,
		);

		const invoiceDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			subscriptionId: input.subscriptionId,
			planTier: input.planTier,
			meteredUnits: input.meteredUnits,
			unitPriceCents: input.unitPriceCents,
			totalAmountCents,
			currency: input.currency,
			billingPeriod: input.billingPeriod,
		});

		const cloudEvent = buildCloudEventEnvelope<Record<string, unknown>>({
			type: STRIPE_BILLING_EVENT_TYPE,
			source: '/kestrel/r03/f20/stripe-billing',
			subject: input.subscriptionId,
			tenantId: principal.tenantId,
			data: {
				subscriptionId: input.subscriptionId,
				planTier: input.planTier,
				meteredUnits: input.meteredUnits,
				unitPriceCents: input.unitPriceCents,
				totalAmountCents,
				currency: input.currency,
				billingPeriod: input.billingPeriod,
				invoiceDigestSha256,
				degradedFallbackUsed: syncOutcome.degradedFallbackUsed,
			},
		});

		const payload: StripeBillingPayload = {
			subscriptionId: input.subscriptionId,
			planTier: input.planTier,
			meteredUnits: input.meteredUnits,
			unitPriceCents: input.unitPriceCents,
			totalAmountCents,
			currency: input.currency,
			billingPeriod: input.billingPeriod,
			invoiceDigestSha256,
			cloudEvent,
			degradedFallbackUsed: syncOutcome.degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey: normalizedKey,
			status: 'metered',
			payload,
		});

		const created = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey: normalizedKey,
			status: 'metered',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F20',
			entityId: created.record.id,
			action: created.deduplicated ? 'billing_meter.create.deduplicated' : 'billing_meter.create',
			latencyMs: Date.now() - startedAt,
		});

		return created;
	}

	public async list(
		tenantId: string,
		limit?: number,
		offset?: number,
	): Promise<readonly FeatureStateRow<StripeBillingPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<StripeBillingPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: unknown,
	): Promise<FeatureStateRow<StripeBillingPayload>> {
		const startedAt = Date.now();
		const parsed = UpdateBillingMeterSchema.safeParse(rawInput);
		if (!parsed.success) {
			const detail = parsed.error.issues.map((issue) => issue.message).join('; ');
			throw new StripeBillingError(detail || 'Invalid billing meter update.', 400, 'INVALID_INPUT');
		}

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new StripeBillingError(`Billing meter record not found: ${id}`, 404, 'NOT_FOUND');
		}

		const input = parsed.data;
		const nextUnits = input.meteredUnits ?? existing.payload.meteredUnits;
		const totalAmountCents = nextUnits * existing.payload.unitPriceCents;

		const syncOutcome = await this.circuitBreaker.execute<boolean>(
			async () => {
				if (this.stripeSyncFn) {
					await this.stripeSyncFn(existing.payload.subscriptionId, totalAmountCents);
				}
				return true;
			},
			() => false,
		);

		const invoiceDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			subscriptionId: existing.payload.subscriptionId,
			planTier: existing.payload.planTier,
			meteredUnits: nextUnits,
			unitPriceCents: existing.payload.unitPriceCents,
			totalAmountCents,
			currency: existing.payload.currency,
			billingPeriod: existing.payload.billingPeriod,
			status: input.status,
		});

		const cloudEvent = buildCloudEventEnvelope<Record<string, unknown>>({
			type: STRIPE_BILLING_EVENT_TYPE,
			source: '/kestrel/r03/f20/stripe-billing',
			subject: existing.payload.subscriptionId,
			tenantId: principal.tenantId,
			data: {
				subscriptionId: existing.payload.subscriptionId,
				planTier: existing.payload.planTier,
				meteredUnits: nextUnits,
				unitPriceCents: existing.payload.unitPriceCents,
				totalAmountCents,
				currency: existing.payload.currency,
				billingPeriod: existing.payload.billingPeriod,
				status: input.status,
				invoiceDigestSha256,
				degradedFallbackUsed: syncOutcome.degradedFallbackUsed,
			},
		});

		const nextPayload: StripeBillingPayload = {
			subscriptionId: existing.payload.subscriptionId,
			planTier: existing.payload.planTier,
			meteredUnits: nextUnits,
			unitPriceCents: existing.payload.unitPriceCents,
			totalAmountCents,
			currency: existing.payload.currency,
			billingPeriod: existing.payload.billingPeriod,
			invoiceDigestSha256,
			cloudEvent,
			degradedFallbackUsed: syncOutcome.degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.status,
			payload: nextPayload,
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
			featureId: 'R03-F20',
			entityId: updated.id,
			action: 'billing_meter.update',
			latencyMs: Date.now() - startedAt,
		});

		return updated;
	}

	public async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F20',
				entityId: id,
				action: 'billing_meter.remove',
				latencyMs: Date.now() - startedAt,
			});
		}
		return deleted;
	}
}
