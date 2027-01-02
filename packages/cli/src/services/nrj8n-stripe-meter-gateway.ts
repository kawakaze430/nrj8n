import { createHash } from 'node:crypto';
import {
	StripeBillingError,
	canonicalNrj8nJson,
	type SqlQueryExecutor,
	type StripeMeterGateway,
	type StripePriceBinding,
} from 'n8n-core';
import { z } from 'zod';

const Ref = z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/);
export const StripeProviderBindingSchema = z
	.object({
		accountKey: Ref,
		livemode: z.boolean(),
		stripeAccountId: z.string().regex(/^acct_[A-Za-z0-9_]{1,120}$/),
		connectedAccountId: z
			.string()
			.regex(/^acct_[A-Za-z0-9_]{1,120}$/)
			.nullable(),
		apiVersion: z.string().regex(/^20[0-9]{2}-[0-9]{2}-[0-9]{2}\.[a-z]+$/),
		secretKeyEnv: z.string().regex(/^NRJ8N_F20_SECRET_[A-Z0-9_]{1,100}$/),
		dispatchEnabled: z.boolean(),
		portal: z
			.object({
				configurationId: z.string().regex(/^bpc_[A-Za-z0-9_]{1,120}$/),
				returnUrl: z
					.string()
					.url()
					.refine((v) => {
						const u = new URL(v);
						return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
					}),
			})
			.strict()
			.optional(),
	})
	.strict()
	.refine((v) => v.connectedAccountId === null || v.connectedAccountId === v.stripeAccountId);
export type StripeProviderBinding = z.infer<typeof StripeProviderBindingSchema>;
const Identity = z.object({ identifier: Digest, accountKey: Ref, livemode: z.boolean() }).strict();
const Request = Identity.extend({
	customerId: z.string().regex(/^cus_[A-Za-z0-9_]{1,124}$/),
	eventName: Ref.max(100),
	units: z.number().int().min(1).max(1_000_000_000_000),
	occurredAtSeconds: z.number().int().positive(),
}).strict();
const Receipt = Identity.extend({ receiptId: Digest, accepted: z.literal(true) }).strict();
type IdentityInput = z.infer<typeof Identity>;
type SendInput = z.infer<typeof Request>;
type ReceiptType = z.infer<typeof Receipt>;
const ProviderReceipt = z.object({
	object: z.literal('billing.meter_event'),
	identifier: Digest,
	event_name: Ref,
	livemode: z.boolean(),
	payload: z.object({ value: z.string(), stripe_customer_id: z.string() }),
	timestamp: z.number().int().positive(),
	created: z.number().int().positive(),
});
type Attempt = Record<string, unknown> & {
	identifier: string;
	account_key: string;
	livemode: boolean;
	request_digest: string;
	provider_binding_digest: string;
	receipt_json: unknown;
	retry_safe: boolean;
};
const hash = (v: unknown) => createHash('sha256').update(JSON.stringify(v)).digest('hex');
const unavailable = () =>
	new StripeBillingError('Stripe meter receipt unavailable.', 503, 'STRIPE_PROVIDER_UNAVAILABLE');
const conflict = () =>
	new StripeBillingError(
		'Stripe submission scope or request changed.',
		409,
		'STRIPE_SUBMISSION_CONFLICT',
	);
const held = () =>
	new StripeBillingError(
		'Stripe deduplication window elapsed; reconcile before any further send.',
		409,
		'STRIPE_RECONCILIATION_REQUIRED',
	);
const table = (
	db: SqlQueryExecutor,
	name:
		| 'nrj8n_f20_stripe_attempts'
		| 'nrj8n_stripe_billing_metering_f20' = 'nrj8n_f20_stripe_attempts',
) => {
	const p = db.tablePrefix ?? '';
	if (p.includes('\0') || Buffer.byteLength(p + name) > 63) throw unavailable();
	return '"' + (p + name).replace(/"/g, '""') + '"';
};
const bindingDigest = (b: StripeProviderBinding) =>
	hash([b.accountKey, b.livemode, b.stripeAccountId, b.connectedAccountId, b.apiVersion]);
async function readJson(response: Response) {
	const length = response.headers.get('content-length');
	if (length !== null && (!/^\d+$/.test(length) || Number(length) > 262144)) {
		await response.body?.cancel();
		throw unavailable();
	}
	if (!response.body) throw unavailable();
	const reader = response.body.getReader();
	let size = 0;
	const chunks: Buffer[] = [];
	try {
		while (true) {
			const next = await reader.read();
			if (next.done) break;
			size += next.value.byteLength;
			if (size > 262144) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(Buffer.from(next.value));
		}
	} finally {
		reader.releaseLock();
	}
	return JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size)),
	) as unknown;
}
const Account = z.object({
	object: z.literal('account'),
	id: z.string().regex(/^acct_[A-Za-z0-9_]+$/),
});
const Meter = z.object({
	object: z.literal('billing.meter'),
	id: z.string().regex(/^mtr_[A-Za-z0-9_]+$/),
	status: z.literal('active'),
	livemode: z.boolean(),
	event_name: Ref,
	customer_mapping: z.object({
		type: z.literal('by_id'),
		event_payload_key: z.literal('stripe_customer_id'),
	}),
	value_settings: z.object({ event_payload_key: z.literal('value') }),
	default_aggregation: z.object({ formula: z.literal('sum') }),
	event_time_window: z.null().optional(),
	dimensions: z.array(z.unknown()).max(0).optional(),
});
const Customer = z.string().regex(/^cus_[A-Za-z0-9_]{1,124}$/);
const SubscriptionIdentity = z.object({
	object: z.literal('subscription'),
	id: z.string().regex(/^sub_[A-Za-z0-9_]{1,124}$/),
	customer: Customer,
	livemode: z.boolean(),
	status: z.string(),
});
const Subscription = SubscriptionIdentity.extend({
	items: z.object({
		has_more: z.boolean(),
		data: z
			.array(
				z.object({
					current_period_start: z.number().int().positive(),
					current_period_end: z.number().int().positive(),
					price: z.object({
						id: z.string().regex(/^price_[A-Za-z0-9_]{1,124}$/),
						object: z.literal('price'),
						active: z.boolean(),
						livemode: z.boolean(),
						currency: z.string().regex(/^[a-z]{3}$/),
						unit_amount: z.number().int().nullable(),
						unit_amount_decimal: z.string().nullable().optional(),
						billing_scheme: z.string(),
						transform_quantity: z.unknown().optional(),
						recurring: z
							.object({
								usage_type: z.string(),
								meter: z
									.union([z.string(), z.object({ id: z.string() })])
									.nullable()
									.optional(),
							})
							.nullable(),
					}),
				}),
			)
			.max(100),
	}),
});
const PriceBinding = z
	.object({
		tenantId: Ref,
		subscriptionId: z.string().regex(/^sub_[A-Za-z0-9_]{1,124}$/),
		customerId: Customer,
		accountKey: Ref,
		livemode: z.boolean(),
		priceId: z.string().regex(/^price_[A-Za-z0-9_]{1,124}$/),
		meterEventName: Ref.max(100),
		unitKind: z.enum(['exec', 'tokens', 'api_call', 'bytes']),
		unitPriceMinor: z.number().int().min(0).max(100000000),
		currency: z.string().regex(/^[a-z]{3}$/),
		pricingVersion: Ref,
	})
	.strict();
const Usage = z
	.object({
		tenantId: Ref,
		subscriptionId: z.string().regex(/^sub_[A-Za-z0-9_]{1,124}$/),
		source: Ref,
		eventId: Ref,
		eventDigest: Digest,
		unitKind: z.enum(['exec', 'tokens', 'api_call', 'bytes']),
		units: z.number().int().min(1).max(1000000000000),
		billable: z.literal(true),
		occurredAtSeconds: z.number().int().positive(),
	})
	.strict();
const Intent = z
	.object({
		id: Digest,
		usage: Usage,
		price: PriceBinding,
		previewAmountMinor: z.string().regex(/^\d+$/),
		status: z.literal('pending'),
		receiptId: z.null(),
	})
	.strict();
const PortalReceipt = z.object({
	object: z.literal('billing_portal.session'),
	id: z.string().regex(/^bps_[A-Za-z0-9_]+$/),
	customer: Customer,
	livemode: z.boolean(),
	url: z.string().url(),
});
type StoredIntent = Record<string, unknown> & {
	tenant_id: string;
	intent_json: unknown;
	intent_digest: string;
};
/** Stripe only guarantees identifier uniqueness for a finite rolling window.
 * There is no individual meter-event GET in the create API. Retain durable
 * first-attempt/receipt evidence; an unknown old submission must never resend. */
export class NativeStripeMeterGateway implements StripeMeterGateway {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly bindings: readonly StripeProviderBinding[],
		private readonly env: (name: string) => string | undefined = (name) => process.env[name],
		private readonly transport: typeof fetch = async (input, init) => await fetch(input, init),
	) {}
	private binding(r: Pick<IdentityInput, 'accountKey' | 'livemode'>, portal = false) {
		const b = this.bindings.find((x) => x.accountKey === r.accountKey && x.livemode === r.livemode);
		if (!b || (portal ? !b.portal : !b.dispatchEnabled)) throw unavailable();
		return b;
	}
	private headers(b: StripeProviderBinding) {
		const key = this.env(b.secretKeyEnv);
		if (
			!key ||
			!new RegExp('^(?:sk|rk)_' + (b.livemode ? 'live' : 'test') + '_[A-Za-z0-9_]{12,256}$').test(
				key,
			)
		)
			throw unavailable();
		const headers: Record<string, string> = {
			authorization: 'Bearer ' + key,
			'stripe-version': b.apiVersion,
			accept: 'application/json',
		};
		if (b.connectedAccountId) headers['stripe-account'] = b.connectedAccountId;
		return headers;
	}
	private async request(
		b: StripeProviderBinding,
		path: string,
		method: 'GET' | 'POST',
		body?: URLSearchParams,
		key?: string,
	) {
		const headers = this.headers(b);
		if (method === 'POST') {
			headers['content-type'] = 'application/x-www-form-urlencoded';
			if (key) headers['idempotency-key'] = key;
		}
		const response = await this.transport('https://api.stripe.com' + path, {
			method,
			headers,
			...(body ? { body } : {}),
			redirect: 'error',
			signal: AbortSignal.timeout(12000),
		});
		if (!response.ok) {
			await response.body?.cancel();
			throw unavailable();
		}
		return await readJson(response);
	}
	private async confirmAccount(b: StripeProviderBinding) {
		const account = Account.parse(await this.request(b, '/v1/account', 'GET'));
		if (account.id !== b.stripeAccountId) throw conflict();
	}
	private async subscription(b: StripeProviderBinding, subscriptionId: string, customerId: string) {
		const raw = await this.request(
				b,
				'/v1/subscriptions/' + encodeURIComponent(subscriptionId),
				'GET',
			),
			sub = SubscriptionIdentity.parse(raw);
		if (sub.id !== subscriptionId || sub.customer !== customerId || sub.livemode !== b.livemode)
			throw conflict();
		return raw;
	}
	private async exactIntent(r: SendInput) {
		const row = (
			await this.db.query<StoredIntent>(
				`SELECT tenant_id,intent_json,intent_digest FROM ${table(this.db, 'nrj8n_stripe_billing_metering_f20')} WHERE id=$1`,
				[r.identifier],
			)
		).rows[0];
		if (!row) throw conflict();
		const i = Intent.parse(row.intent_json);
		if (
			i.id !== r.identifier ||
			i.price.tenantId !== row.tenant_id ||
			i.usage.tenantId !== row.tenant_id ||
			i.price.subscriptionId !== i.usage.subscriptionId ||
			i.price.accountKey !== r.accountKey ||
			i.price.livemode !== r.livemode ||
			i.price.customerId !== r.customerId ||
			i.price.meterEventName !== r.eventName ||
			i.usage.units !== r.units ||
			i.usage.occurredAtSeconds !== r.occurredAtSeconds ||
			i.usage.unitKind !== i.price.unitKind ||
			createHash('sha256')
				.update(canonicalNrj8nJson({ usage: i.usage, price: i.price }))
				.digest('hex') !== row.intent_digest
		)
			throw conflict();
		return i;
	}
	private async validateMeter(b: StripeProviderBinding, r: SendInput, p: StripePriceBinding) {
		await this.confirmAccount(b);
		const sub = Subscription.parse(await this.subscription(b, p.subscriptionId, p.customerId));
		// No late charge against a closed billing period or an altered price/meter.
		if (sub.status !== 'active' || sub.items.has_more) throw held();
		const items = sub.items.data.filter((item) => item.price.id === p.priceId);
		if (items.length !== 1) throw conflict();
		const item = items[0],
			actual = item.price;
		if (
			r.occurredAtSeconds < item.current_period_start ||
			r.occurredAtSeconds >= item.current_period_end ||
			!actual.active ||
			actual.livemode !== p.livemode ||
			actual.currency !== p.currency ||
			actual.unit_amount !== p.unitPriceMinor ||
			actual.billing_scheme !== 'per_unit' ||
			(actual.transform_quantity !== null && actual.transform_quantity !== undefined) ||
			actual.recurring?.usage_type !== 'metered' ||
			!actual.recurring.meter ||
			(actual.unit_amount_decimal !== undefined &&
				actual.unit_amount_decimal !== null &&
				!new RegExp('^' + p.unitPriceMinor + '(?:[.]0+)?$').test(actual.unit_amount_decimal))
		)
			throw conflict();
		const meterId =
			typeof actual.recurring.meter === 'string'
				? actual.recurring.meter
				: actual.recurring.meter.id;
		if (!/^mtr_[A-Za-z0-9_]{1,124}$/.test(meterId)) throw conflict();
		const meter = Meter.parse(
			await this.request(b, '/v1/billing/meters/' + encodeURIComponent(meterId), 'GET'),
		);
		if (
			meter.id !== meterId ||
			meter.livemode !== p.livemode ||
			meter.event_name !== p.meterEventName
		)
			throw conflict();
	}
	async openPortal(p: StripePriceBinding, idempotencyKey: string) {
		const b = this.binding(p, true),
			portal = b.portal;
		if (!portal) throw unavailable();
		await this.confirmAccount(b);
		await this.subscription(b, p.subscriptionId, p.customerId);
		const result = PortalReceipt.parse(
			await this.request(
				b,
				'/v1/billing_portal/sessions',
				'POST',
				new URLSearchParams({
					customer: p.customerId,
					configuration: portal.configurationId,
					return_url: portal.returnUrl,
				}),
				idempotencyKey,
			),
		);
		const url = new URL(result.url);
		if (
			result.customer !== p.customerId ||
			result.livemode !== p.livemode ||
			url.protocol !== 'https:' ||
			url.hostname !== 'billing.stripe.com' ||
			url.username ||
			url.password ||
			url.port ||
			!url.pathname.startsWith('/p/session/')
		)
			throw conflict();
		return { url: url.href, livemode: p.livemode };
	}

	private async row(r: IdentityInput) {
		const rows = await this.db.query<Attempt>(
			`SELECT *,first_attempt_at>clock_timestamp()-interval '23 hours' AS retry_safe FROM ${table(this.db)} WHERE identifier=$1`,
			[r.identifier],
		);
		const row = rows.rows[0];
		if (row && (row.account_key !== r.accountKey || row.livemode !== r.livemode)) throw conflict();
		return row ?? null;
	}
	private receipt(r: IdentityInput, value: unknown): ReceiptType {
		const receipt = Receipt.parse(value);
		if (
			receipt.identifier !== r.identifier ||
			receipt.accountKey !== r.accountKey ||
			receipt.livemode !== r.livemode ||
			receipt.receiptId !== r.identifier
		)
			throw conflict();
		return receipt;
	}
	async lookup(raw: IdentityInput) {
		const r = Identity.parse(raw),
			b = this.binding(r),
			row = await this.row(r);
		if (!row) return null;
		if (row.provider_binding_digest !== bindingDigest(b)) throw conflict();
		if (row.receipt_json !== null) return this.receipt(r, row.receipt_json);
		if (!row.retry_safe) throw held();
		return null;
	}
	async send(raw: SendInput) {
		const r = Request.parse(raw),
			b = this.binding(r),
			provider = bindingDigest(b),
			requestDigest = hash([
				r.identifier,
				r.accountKey,
				r.livemode,
				r.customerId,
				r.eventName,
				r.units,
				r.occurredAtSeconds,
			]);
		const intent = await this.exactIntent(r);
		const now = Math.floor(Date.now() / 1000);
		if (r.occurredAtSeconds > now || r.occurredAtSeconds < now - 34 * 86400) throw held();
		const existing = await this.row(r);
		if (
			existing &&
			(existing.request_digest !== requestDigest || existing.provider_binding_digest !== provider)
		)
			throw conflict();
		if (existing?.receipt_json) return this.receipt(r, existing.receipt_json);
		if (existing && !existing.retry_safe) throw held();
		try {
			await this.validateMeter(b, r, intent.price);
		} catch (error) {
			if (error instanceof z.ZodError) throw conflict();
			throw error;
		}
		// This reservation commits BEFORE the meter network write, including lost-response cases.
		await this.db.query(
			`INSERT INTO ${table(this.db)}(identifier,account_key,livemode,request_digest,provider_binding_digest) VALUES($1,$2,$3,$4,$5) ON CONFLICT(identifier) DO NOTHING`,
			[r.identifier, r.accountKey, r.livemode, requestDigest, provider],
		);
		const prior = await this.row(r);
		if (
			!prior ||
			prior.request_digest !== requestDigest ||
			prior.provider_binding_digest !== provider
		)
			throw conflict();
		if (prior.receipt_json !== null) return this.receipt(r, prior.receipt_json);
		if (!prior.retry_safe) throw held();
		const form = new URLSearchParams({
			event_name: r.eventName,
			identifier: r.identifier,
			timestamp: String(r.occurredAtSeconds),
			'payload[value]': String(r.units),
			'payload[stripe_customer_id]': r.customerId,
		});
		const result = ProviderReceipt.parse(
			await this.request(
				b,
				'/v1/billing/meter_events',
				'POST',
				form,
				'nrj8n-meter-' + r.identifier,
			),
		);
		if (
			result.identifier !== r.identifier ||
			result.event_name !== r.eventName ||
			result.livemode !== r.livemode ||
			result.timestamp !== r.occurredAtSeconds ||
			result.payload.value !== String(r.units) ||
			result.payload.stripe_customer_id !== r.customerId
		)
			throw conflict();
		const receipt: ReceiptType = {
			identifier: r.identifier,
			accountKey: r.accountKey,
			livemode: r.livemode,
			receiptId: r.identifier,
			accepted: true,
		};
		await this.db.query(
			`UPDATE ${table(this.db)} SET receipt_json=$2::jsonb,confirmed_at=clock_timestamp() WHERE identifier=$1 AND receipt_json IS NULL AND request_digest=$3 AND provider_binding_digest=$4`,
			[r.identifier, JSON.stringify(receipt), requestDigest, provider],
		);
		const saved = await this.row(r);
		if (
			!saved ||
			saved.request_digest !== requestDigest ||
			saved.provider_binding_digest !== provider
		)
			throw conflict();
		return this.receipt(r, saved.receipt_json);
	}
	async submissionState(r: IdentityInput) {
		const row = await this.row(Identity.parse(r));
		return {
			state: !row
				? 'unattempted'
				: row.receipt_json !== null
					? 'provider_accepted'
					: row.retry_safe
						? 'awaiting_receipt'
						: 'reconciliation_required',
		};
	}
}
