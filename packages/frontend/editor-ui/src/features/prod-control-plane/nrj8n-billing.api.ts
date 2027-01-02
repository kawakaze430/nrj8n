type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => {
	if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('Invalid billing response.');
	return v as Obj;
};
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(v) && v !== '.' && v !== '..';
const subscription = (v: unknown): v is string =>
	typeof v === 'string' && /^sub_[A-Za-z0-9_]{1,124}$/.test(v);
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const currency = (v: unknown): v is string => typeof v === 'string' && /^[a-z]{3}$/.test(v);
const unit = (v: unknown): v is string =>
	['exec', 'tokens', 'api_call', 'bytes'].includes(String(v));
const source = (v: unknown): v is string =>
	['execution-engine', 'r38-ai', 'connector', 'storage'].includes(String(v));
export interface BillingPlan {
	subscriptionId: string;
	accountKey: string;
	livemode: boolean;
	source: string;
	unitKind: string;
	unitPriceMinor: number;
	currency: string;
	pricingVersion: string;
	portalAvailable: boolean;
}
export function decodePlan(v: unknown): BillingPlan {
	const p = obj(v);
	if (
		!subscription(p.subscriptionId) ||
		!ref(p.accountKey) ||
		typeof p.livemode !== 'boolean' ||
		!source(p.source) ||
		!unit(p.unitKind) ||
		!Number.isSafeInteger(p.unitPriceMinor) ||
		Number(p.unitPriceMinor) < 0 ||
		!currency(p.currency) ||
		!ref(p.pricingVersion) ||
		typeof p.portalAvailable !== 'boolean'
	)
		throw new Error('Invalid billing plan.');
	return {
		subscriptionId: p.subscriptionId,
		accountKey: p.accountKey,
		livemode: p.livemode,
		source: p.source,
		unitKind: p.unitKind,
		unitPriceMinor: Number(p.unitPriceMinor),
		currency: p.currency,
		pricingVersion: p.pricingVersion,
		portalAvailable: p.portalAvailable,
	};
}
export function decodePortal(raw: unknown, livemode: boolean) {
	const p = obj(raw);
	if (p.schemaVersion !== 1 || p.livemode !== livemode || typeof p.url !== 'string')
		throw new Error('Invalid portal session.');
	const u = new URL(p.url);
	if (
		u.protocol !== 'https:' ||
		u.hostname !== 'billing.stripe.com' ||
		u.username ||
		u.password ||
		u.port ||
		!u.pathname.startsWith('/p/session/')
	)
		throw new Error('Invalid Stripe portal destination.');
	return u.href;
}
export interface MeterView {
	id: string;
	status: 'pending' | 'submitted';
	previewAmountMinor: string;
	submissionState?: string;
}
export function decodeMeter(raw: unknown, expectedId?: string): MeterView {
	const v = obj(raw);
	if (
		v.schemaVersion !== 1 ||
		!digest(v.id) ||
		(expectedId !== undefined && v.id !== expectedId) ||
		(v.status !== 'pending' && v.status !== 'submitted') ||
		typeof v.previewAmountMinor !== 'string' ||
		!/^\d{1,30}$/.test(v.previewAmountMinor) ||
		(v.submissionState !== undefined &&
			!['unattempted', 'provider_accepted', 'awaiting_receipt', 'reconciliation_required'].includes(
				String(v.submissionState),
			))
	)
		throw new Error('Invalid meter response.');
	return {
		id: v.id,
		status: v.status,
		previewAmountMinor: v.previewAmountMinor,
		...(v.submissionState ? { submissionState: String(v.submissionState) } : {}),
	};
}
export interface InvoiceEvidence {
	invoiceId: string;
	state: string;
	amountDueMinor: number;
	amountPaidMinor: number;
	currency: string;
	reviewRequired: boolean;
	periodStart: number;
	periodEnd: number;
}
export interface SubscriptionEvidence {
	evidence: string;
	invoices: InvoiceEvidence[];
	truncated: boolean;
}
const invoiceStates = ['open', 'payment_failed', 'paid', 'void', 'uncollectible'];
export function decodeSubscriptionEvidence(raw: unknown, p: BillingPlan): SubscriptionEvidence {
	const v = obj(raw);
	if (
		v.schemaVersion !== 1 ||
		v.subscriptionId !== p.subscriptionId ||
		v.accountKey !== p.accountKey ||
		v.livemode !== p.livemode ||
		![
			'review_required',
			'no_verified_current_period',
			'verified_paid_period',
			'payment_not_verified',
		].includes(String(v.evidence)) ||
		!Array.isArray(v.invoices) ||
		v.invoices.length > 100 ||
		typeof v.truncated !== 'boolean'
	)
		throw new Error('Invalid invoice evidence.');
	const invoices = v.invoices.map((x) => {
		const r = obj(x),
			i = obj(r.invoice);
		if (
			i.subscriptionId !== p.subscriptionId ||
			i.accountKey !== p.accountKey ||
			i.livemode !== p.livemode ||
			typeof i.invoiceId !== 'string' ||
			!/^in_[A-Za-z0-9_]{1,124}$/.test(i.invoiceId) ||
			!invoiceStates.includes(String(i.state)) ||
			!Number.isSafeInteger(i.amountDueMinor) ||
			Number(i.amountDueMinor) < 0 ||
			!Number.isSafeInteger(i.amountPaidMinor) ||
			Number(i.amountPaidMinor) < 0 ||
			!currency(i.currency) ||
			!Number.isSafeInteger(i.periodStart) ||
			!Number.isSafeInteger(i.periodEnd) ||
			Number(i.periodEnd) < Number(i.periodStart) ||
			typeof r.reviewRequired !== 'boolean'
		)
			throw new Error('Invalid invoice evidence.');
		return {
			invoiceId: i.invoiceId,
			state: String(i.state),
			amountDueMinor: Number(i.amountDueMinor),
			amountPaidMinor: Number(i.amountPaidMinor),
			currency: i.currency,
			reviewRequired: r.reviewRequired,
			periodStart: Number(i.periodStart),
			periodEnd: Number(i.periodEnd),
		};
	});
	return { evidence: String(v.evidence), invoices, truncated: v.truncated };
}
export class NativeBillingClient {
	constructor(
		private readonly transport: typeof fetch = async (input, init) => await fetch(input, init),
	) {}
	private path(project: string) {
		if (!ref(project)) throw new Error('Invalid project ID.');
		return '/api/v2/nrj8n/stripe-usage-metering-self-serve-billing/' + encodeURIComponent(project);
	}
	private async request(
		path: string,
		method: 'GET' | 'POST',
		body: unknown,
		key: string | undefined,
		signal: AbortSignal,
	) {
		const response = await this.transport(path, {
			method,
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			headers: {
				accept: 'application/json',
				...(method === 'POST' ? { 'content-type': 'application/json' } : {}),
				...(key ? { 'idempotency-key': key } : {}),
			},
			...(method === 'POST' ? { body: JSON.stringify(body) } : {}),
			signal,
		});
		if (!response.ok) throw new Error('Billing request failed (HTTP ' + response.status + ').');
		const text = await response.text();
		if (text.length > 1024 * 1024) throw new Error('Billing response too large.');
		return obj(JSON.parse(text)).data;
	}
	async plans(project: string, signal: AbortSignal) {
		const result = obj(
			await this.request(this.path(project) + '/plans', 'GET', undefined, undefined, signal),
		);
		if (result.schemaVersion !== 1 || !Array.isArray(result.items) || result.items.length > 500)
			throw new Error('Invalid billing plans.');
		return result.items.map(decodePlan);
	}
	async meter(project: string, p: BillingPlan, eventId: string, key: string, signal: AbortSignal) {
		if (!ref(eventId)) throw new Error('Invalid measured usage reference.');
		return decodeMeter(
			await this.request(
				this.path(project) + '/meters',
				'POST',
				{
					schemaVersion: 1,
					usage: { subscriptionId: p.subscriptionId, usageSource: p.source, usageEventId: eventId },
				},
				key,
				signal,
			),
		);
	}
	async readMeter(project: string, id: string, signal: AbortSignal) {
		if (!digest(id)) throw new Error('Invalid meter identifier.');
		return decodeMeter(
			await this.request(this.path(project) + '/meters/' + id, 'GET', undefined, undefined, signal),
			id,
		);
	}
	async evidence(project: string, p: BillingPlan, signal: AbortSignal) {
		return decodeSubscriptionEvidence(
			await this.request(
				this.path(project) +
					'/subscriptions/' +
					encodeURIComponent(p.accountKey) +
					'/' +
					(p.livemode ? 'live' : 'test') +
					'/' +
					encodeURIComponent(p.subscriptionId) +
					'/evidence',
				'GET',
				undefined,
				undefined,
				signal,
			),
			p,
		);
	}
	async portal(project: string, p: BillingPlan, key: string, signal: AbortSignal) {
		if (!p.portalAvailable) throw new Error('Billing portal is unavailable.');
		return decodePortal(
			await this.request(
				this.path(project) + '/portal',
				'POST',
				{
					schemaVersion: 1,
					subscriptionId: p.subscriptionId,
					accountKey: p.accountKey,
					livemode: p.livemode,
				},
				key,
				signal,
			),
			p.livemode,
		);
	}
}
