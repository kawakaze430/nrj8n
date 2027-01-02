import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	parseStripeInvoiceEvidence,
	previewMeterMinorUnits,
	projectInvoice,
	verifyStripeWebhookSignature,
	type StripeEndpointProfile,
	type InvoiceProjection,
} from './r03-f20-stripe-evidence';

export const STRIPE_BILLING_EVENT_TYPE =
	'com.kestrel.r03.stripe_usage_metering_self_serve_billing.v1';
const METER_TOPIC = 'nrj8n.stripe.meter-intent';
const ref = z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/);
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const sub = z.string().regex(/^sub_[A-Za-z0-9_]{1,124}$/);
const cust = z.string().regex(/^cus_[A-Za-z0-9_]{1,124}$/);
const unit = z.enum(['exec', 'tokens', 'api_call', 'bytes']);
export const CreateBillingMeterSchema = z
	.object({ subscriptionId: sub, usageSource: ref, usageEventId: ref })
	.strict();
export const UpdateBillingMeterSchema = z.object({ action: z.literal('reconcile') }).strict();
const UsageFact = z
	.object({
		tenantId: ref,
		subscriptionId: sub,
		source: ref,
		eventId: ref,
		eventDigest: digest,
		unitKind: unit,
		units: z.number().int().min(1).max(1_000_000_000_000),
		billable: z.literal(true),
		occurredAtSeconds: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
	})
	.strict();
const PriceBinding = z
	.object({
		tenantId: ref,
		subscriptionId: sub,
		customerId: cust,
		accountKey: ref,
		livemode: z.boolean(),
		priceId: ref,
		meterEventName: ref,
		unitKind: unit,
		unitPriceMinor: z.number().int().min(0).max(100_000_000),
		currency: z.string().regex(/^[a-z]{3}$/),
		pricingVersion: ref,
	})
	.strict();
export type StripeUsageFact = z.infer<typeof UsageFact>;
export type StripePriceBinding = z.infer<typeof PriceBinding>;
type Principal = { tenantId: string; actorId: string };
export type StripeBillingAuthority = {
	authorize(
		principal: Principal,
		subscriptionId: string,
		action: 'meter' | 'read' | 'dispatch',
	): Promise<boolean>;
	/** Must resolve signed, billable F11 evidence and a current tenant subscription, not caller claims. */
	usage(principal: Principal, source: string, eventId: string): Promise<unknown>;
	price(
		principal: Principal,
		subscriptionId: string,
		unitKind: StripeUsageFact['unitKind'],
		occurredAtSeconds: number,
	): Promise<unknown>;
	/** Resolve exclusively by trusted configured endpoint identifier; never select secrets using event content. */
	endpoint(endpointId: string): Promise<StripeEndpointProfile | null>;
	subscription(
		accountKey: string,
		livemode: boolean,
		customerId: string,
		subscriptionId: string,
	): Promise<unknown>;
};
export type StripeMeterIntent = {
	id: string;
	usage: StripeUsageFact;
	price: StripePriceBinding;
	previewAmountMinor: string;
	status: 'pending' | 'submitted';
	receiptId: string | null;
};
export type StripeMeterGateway = {
	lookup(request: { identifier: string; accountKey: string; livemode: boolean }): Promise<unknown>;
	send(request: {
		identifier: string;
		accountKey: string;
		livemode: boolean;
		customerId: string;
		eventName: string;
		units: number;
		occurredAtSeconds: number;
	}): Promise<unknown>;
};
const Receipt = z
	.object({
		identifier: digest,
		accountKey: ref,
		livemode: z.boolean(),
		receiptId: ref,
		accepted: z.literal(true),
	})
	.strict();
export class StripeBillingError extends Error {
	constructor(
		message: string,
		readonly statusCode = 400,
		readonly code = 'STRIPE_BILLING_ERROR',
	) {
		super(message);
		this.name = 'StripeBillingError';
	}
}
const hash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
const table = (db: SqlQueryExecutor, name: string) => qualifyNrj8nTable(db, name);
const denied = () =>
	new StripeBillingError('Billing resource access denied.', 403, 'BILLING_ACCESS_DENIED');
type MeterRow = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	intent_json: StripeMeterIntent;
	intent_digest: string;
	status: 'pending' | 'submitted';
	receipt_id: string | null;
};
type EventRow = Record<string, unknown> & { tenant_id: string; event_digest: string };
type InvoiceRow = Record<string, unknown> & {
	tenant_id: string;
	projection_json: InvoiceProjection;
};
const dto = (row: MeterRow) => ({
	...row.intent_json,
	status: row.status,
	receiptId: row.receipt_id,
});
function validateScope(p: Principal) {
	ref.parse(p.tenantId);
	ref.parse(p.actorId);
}
async function findMeter(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	const r = await db.query<MeterRow>(
		`SELECT * FROM ${table(db, 'nrj8n_stripe_billing_metering_f20')} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[tenantId, id],
	);
	return r.rows[0] ?? null;
}
async function storeInvoice(
	db: SqlQueryExecutor,
	tenantId: string,
	evidence: NonNullable<ReturnType<typeof parseStripeInvoiceEvidence>>,
	eventDigest: string,
) {
	const events = table(db, 'nrj8n_stripe_events_f20'),
		invoices = table(db, 'nrj8n_stripe_invoices_f20');
	const scope = [evidence.accountKey, evidence.livemode, evidence.eventId];
	const added = await db.query(
		`INSERT INTO ${events}(account_key,livemode,event_id,tenant_id,event_digest,evidence_json) VALUES($1,$2,$3,$4,$5,$6::jsonb)
		ON CONFLICT(account_key,livemode,event_id) DO NOTHING RETURNING event_id`,
		[...scope, tenantId, eventDigest, canonicalNrj8nJson(evidence)],
	);
	if (added.rowCount === 0) {
		const prior = (
			await db.query<EventRow>(
				`SELECT tenant_id,event_digest FROM ${events} WHERE account_key=$1 AND livemode=$2 AND event_id=$3`,
				scope,
			)
		).rows[0];
		if (!prior || prior.tenant_id !== tenantId || prior.event_digest !== eventDigest)
			throw new StripeBillingError('Stripe event identity conflict.', 409, 'STRIPE_EVENT_CONFLICT');
		return { eventId: evidence.eventId, invoiceId: evidence.invoiceId, eventDeduplicated: true };
	}
	const key = [evidence.accountKey, evidence.livemode, evidence.invoiceId],
		initial = canonicalNrj8nJson(projectInvoice(null, evidence));
	await db.query(
		`INSERT INTO ${invoices}(account_key,livemode,invoice_id,tenant_id,projection_json) VALUES($1,$2,$3,$4,$5::jsonb)
		ON CONFLICT(account_key,livemode,invoice_id) DO NOTHING`,
		[...key, tenantId, initial],
	);
	const current = (
		await db.query<InvoiceRow>(
			`SELECT tenant_id,projection_json FROM ${invoices} WHERE account_key=$1 AND livemode=$2 AND invoice_id=$3 FOR UPDATE`,
			key,
		)
	).rows[0];
	if (!current || current.tenant_id !== tenantId)
		throw new StripeBillingError(
			'Stripe invoice ownership conflict.',
			409,
			'STRIPE_INVOICE_CONFLICT',
		);
	const next = projectInvoice(current.projection_json, evidence);
	await db.query(
		`UPDATE ${invoices} SET projection_json=$5::jsonb,updated_at=clock_timestamp() WHERE account_key=$1 AND livemode=$2 AND invoice_id=$3 AND tenant_id=$4`,
		[...key, tenantId, canonicalNrj8nJson(next)],
	);
	return { eventId: evidence.eventId, invoiceId: evidence.invoiceId, eventDeduplicated: false };
}

export class StripeBillingService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: StripeBillingAuthority,
		private readonly gateway: StripeMeterGateway | null,
	) {}
	async create(p: Principal, key: string, raw: unknown) {
		const started = Date.now();
		validateScope(p);
		const input = CreateBillingMeterSchema.parse(raw);
		if (!(await this.authority.authorize(p, input.subscriptionId, 'meter'))) throw denied();
		const usage = UsageFact.parse(
			await this.authority.usage(p, input.usageSource, input.usageEventId),
		);
		if (
			usage.tenantId !== p.tenantId ||
			usage.subscriptionId !== input.subscriptionId ||
			usage.source !== input.usageSource ||
			usage.eventId !== input.usageEventId ||
			usage.occurredAtSeconds > Math.floor(Date.now() / 1000)
		)
			throw denied();
		const price = PriceBinding.parse(
			await this.authority.price(p, input.subscriptionId, usage.unitKind, usage.occurredAtSeconds),
		);
		if (
			price.tenantId !== p.tenantId ||
			price.subscriptionId !== input.subscriptionId ||
			price.unitKind !== usage.unitKind
		)
			throw denied();
		const id = hash({ tenantId: p.tenantId, source: usage.source, eventId: usage.eventId }),
			intentDigest = hash({ usage, price });
		const intent: StripeMeterIntent = {
			id,
			usage,
			price,
			previewAmountMinor: previewMeterMinorUnits(usage.units, price.unitPriceMinor),
			status: 'pending',
			receiptId: null,
		};
		return await this.coordinator.execute(
			{ ...p, operation: 'f20.meter', idempotencyKey: key, request: { id, intentDigest } },
			async (db) => {
				if (!(await this.authority.authorize(p, input.subscriptionId, 'meter'))) throw denied();
				const t = table(db, 'nrj8n_stripe_billing_metering_f20');
				const added = await db.query(
					`INSERT INTO ${t}(id,tenant_id,usage_source,usage_event_id,intent_json,intent_digest,status) VALUES($1,$2,$3,$4,$5::jsonb,$6,'pending') ON CONFLICT(tenant_id,usage_source,usage_event_id) DO NOTHING RETURNING id`,
					[id, p.tenantId, usage.source, usage.eventId, canonicalNrj8nJson(intent), intentDigest],
				);
				const existing = await findMeter(db, p.tenantId, id, true);
				if (!existing || existing.intent_digest !== intentDigest)
					throw new StripeBillingError(
						'Measured event already has a conflicting billing binding.',
						409,
						'METER_EVENT_CONFLICT',
					);
				if (added.rowCount === 1) {
					await new PostgresUsageLedgerRepository(db).append({
						tenantId: p.tenantId,
						actorId: p.actorId,
						featureId: 'R03-F20',
						entityId: id,
						action: 'meter_intent',
						latencyMs: Math.max(0, Date.now() - started),
					});
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: 'stripe-meter:' + id,
						topic: METER_TOPIC,
						payload: { intentId: id },
					});
				}
				return {
					id,
					status: existing.status,
					previewAmountMinor: intent.previewAmountMinor,
					eventDeduplicated: added.rowCount === 0,
				};
			},
		);
	}
	async getById(p: Principal, id: string) {
		validateScope(p);
		const row = await findMeter(this.db, p.tenantId, digest.parse(id));
		if (!row || !(await this.authority.authorize(p, row.intent_json.price.subscriptionId, 'read')))
			return null;
		return dto(row);
	}
	async getInvoice(p: Principal, accountKey: string, livemode: boolean, invoiceId: string) {
		validateScope(p);
		const row = (
			await this.db.query<InvoiceRow>(
				`SELECT tenant_id,projection_json FROM ${table(this.db, 'nrj8n_stripe_invoices_f20')} WHERE tenant_id=$1 AND account_key=$2 AND livemode=$3 AND invoice_id=$4`,
				[p.tenantId, accountKey, livemode, invoiceId],
			)
		).rows[0];
		if (
			!row ||
			!(await this.authority.authorize(p, row.projection_json.invoice.subscriptionId, 'read'))
		)
			return null;
		return row.projection_json;
	}
	/** Read only verified invoice evidence; a meter receipt or portal session is
	 * never a payment or entitlement grant. Mixed/contradictory evidence holds. */
	async subscriptionEvidence(
		p: Principal,
		subscriptionId: string,
		accountKey: string,
		livemode: boolean,
		nowSeconds = Math.floor(Date.now() / 1000),
	) {
		validateScope(p);
		sub.parse(subscriptionId);
		ref.parse(accountKey);
		if (!(await this.authority.authorize(p, subscriptionId, 'read'))) throw denied();
		const rows = (
			await this.db.query<InvoiceRow>(
				`SELECT tenant_id,projection_json FROM ${table(this.db, 'nrj8n_stripe_invoices_f20')}
			WHERE tenant_id=$1 AND account_key=$2 AND livemode=$3 AND projection_json->'invoice'->>'subscriptionId'=$4
			ORDER BY updated_at DESC,invoice_id LIMIT 101`,
				[p.tenantId, accountKey, livemode, subscriptionId],
			)
		).rows;
		const invoices = rows.slice(0, 100).map((r) => r.projection_json);
		const current = invoices.filter(
			(x) => x.invoice.periodStart <= nowSeconds && nowSeconds < x.invoice.periodEnd,
		);
		const evidence =
			rows.length > 100 ||
			current.some((x) => x.reviewRequired) ||
			(current.some((x) => x.invoice.state === 'paid') &&
				current.some((x) => x.invoice.state !== 'paid'))
				? 'review_required'
				: current.length === 0
					? 'no_verified_current_period'
					: current.every((x) => x.invoice.state === 'paid')
						? 'verified_paid_period'
						: 'payment_not_verified';
		if (!(await this.authority.authorize(p, subscriptionId, 'read'))) throw denied();
		return {
			subscriptionId,
			accountKey,
			livemode,
			evidence,
			invoices,
			truncated: rows.length > 100,
		};
	}

	async processWebhook(
		endpointId: string,
		raw: Buffer,
		header: string,
		nowSeconds = Math.floor(Date.now() / 1000),
	) {
		const started = Date.now();
		ref.parse(endpointId);
		const profile = await this.authority.endpoint(endpointId);
		if (
			!profile ||
			profile.endpointId !== endpointId ||
			!ref.safeParse(profile.accountKey).success ||
			!verifyStripeWebhookSignature(raw, header, profile.secrets, nowSeconds)
		)
			throw new StripeBillingError(
				'Stripe webhook authentication failed.',
				401,
				'STRIPE_SIGNATURE_INVALID',
			);
		let evidence: ReturnType<typeof parseStripeInvoiceEvidence>;
		try {
			evidence = parseStripeInvoiceEvidence(raw, profile, nowSeconds);
		} catch {
			throw new StripeBillingError(
				'Invalid authenticated Stripe snapshot.',
				400,
				'STRIPE_EVENT_INVALID',
			);
		}
		if (!evidence) return { ignored: true };
		const binding = PriceBinding.parse(
			await this.authority.subscription(
				evidence.accountKey,
				evidence.livemode,
				evidence.customerId,
				evidence.subscriptionId,
			),
		);
		if (
			binding.accountKey !== evidence.accountKey ||
			binding.livemode !== evidence.livemode ||
			binding.customerId !== evidence.customerId ||
			binding.subscriptionId !== evidence.subscriptionId ||
			binding.currency !== evidence.currency
		)
			throw denied();
		const eventDigest = hash(evidence);
		return await this.coordinator.execute(
			{
				tenantId: binding.tenantId,
				actorId: 'stripe-webhook',
				operation: 'f20.invoice-event',
				idempotencyKey: hash({
					accountKey: evidence.accountKey,
					livemode: evidence.livemode,
					eventId: evidence.eventId,
				}),
				request: { eventDigest },
			},
			async (db) => {
				const current = PriceBinding.parse(
					await this.authority.subscription(
						evidence.accountKey,
						evidence.livemode,
						evidence.customerId,
						evidence.subscriptionId,
					),
				);
				if (
					current.tenantId !== binding.tenantId ||
					current.accountKey !== evidence.accountKey ||
					current.livemode !== evidence.livemode ||
					current.customerId !== evidence.customerId ||
					current.subscriptionId !== evidence.subscriptionId ||
					current.currency !== evidence.currency
				)
					throw denied();
				const result = await storeInvoice(db, binding.tenantId, evidence, eventDigest);
				if (!result.eventDeduplicated) {
					await new PostgresUsageLedgerRepository(db).append({
						tenantId: binding.tenantId,
						actorId: 'stripe-webhook',
						featureId: 'R03-F20',
						entityId: evidence.invoiceId,
						action: 'invoice_event',
						latencyMs: Math.max(0, Date.now() - started),
					});
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: binding.tenantId,
						eventKey:
							'stripe-invoice:' + hash([evidence.accountKey, evidence.livemode, evidence.eventId]),
						topic: STRIPE_BILLING_EVENT_TYPE,
						payload: { eventId: evidence.eventId, invoiceId: evidence.invoiceId, eventDigest },
					});
				}
				return result;
			},
		);
	}
	async dispatch(p: Principal) {
		const started = Date.now();
		validateScope(p);
		if (!this.gateway) return { status: 'pending' };
		const outbox = new PostgresNrj8nOutbox(this.db),
			claims = await outbox.claim(p.tenantId, 1, 60, METER_TOPIC),
			claim = claims[0];
		if (!claim) return { status: 'empty' };
		const payload = z.object({ intentId: digest }).strict().parse(claim.payload),
			row = await findMeter(this.db, p.tenantId, payload.intentId);
		if (!row) throw new StripeBillingError('Meter intent missing.', 409, 'METER_INTENT_MISSING');
		const { usage, price, id } = row.intent_json;
		if (!(await this.authority.authorize(p, price.subscriptionId, 'dispatch'))) {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw denied();
		}
		const identity = { identifier: id, accountKey: price.accountKey, livemode: price.livemode };
		let receipt: z.infer<typeof Receipt>;
		try {
			const prior = await this.gateway.lookup(identity);
			receipt = Receipt.parse(
				prior ??
					(await this.gateway.send({
						...identity,
						customerId: price.customerId,
						eventName: price.meterEventName,
						units: usage.units,
						occurredAtSeconds: usage.occurredAtSeconds,
					})),
			);
			if (
				receipt.identifier !== id ||
				receipt.accountKey !== price.accountKey ||
				receipt.livemode !== price.livemode
			)
				throw new Error('Receipt scope mismatch.');
		} catch (error) {
			const hold =
				error instanceof StripeBillingError &&
				['STRIPE_RECONCILIATION_REQUIRED', 'STRIPE_SUBMISSION_CONFLICT'].includes(error.code);
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, hold ? 3600 : 5);
			return { status: hold ? 'reconciliation_required' : 'pending_retry' };
		}
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f20.meter-receipt',
				idempotencyKey: hash({ claimId: claim.id, leaseId: claim.leaseId }),
				request: { id, receiptId: receipt.receiptId },
			},
			async (db) => {
				if (!(await this.authority.authorize(p, price.subscriptionId, 'dispatch'))) throw denied();
				const current = await findMeter(db, p.tenantId, id, true);
				if (!current || (current.receipt_id && current.receipt_id !== receipt.receiptId))
					throw new StripeBillingError('Meter receipt conflict.', 409, 'METER_RECEIPT_CONFLICT');
				if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
					throw new StripeBillingError('Meter lease expired.', 409, 'METER_LEASE_LOST');
				await db.query(
					`UPDATE ${table(db, 'nrj8n_stripe_billing_metering_f20')} SET status='submitted',receipt_id=$3,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, receipt.receiptId],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F20',
					entityId: id,
					action: 'meter_submitted',
					latencyMs: Math.max(0, Date.now() - started),
				});
				return { status: 'submitted', id, receiptId: receipt.receiptId };
			},
		);
	}
	async remove(_p: Principal, _id: string): Promise<boolean> {
		throw new StripeBillingError(
			'Billing evidence is immutable.',
			409,
			'BILLING_HISTORY_IMMUTABLE',
		);
	}
}
export {
	verifyStripeWebhookSignature,
	parseStripeInvoiceEvidence,
	projectInvoice,
	previewMeterMinorUnits,
};
export type {
	StripeEndpointProfile,
	InvoiceProjection,
	StripeInvoiceEvidence,
} from './r03-f20-stripe-evidence';
