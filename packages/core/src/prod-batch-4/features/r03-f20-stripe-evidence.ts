import { createHmac, timingSafeEqual } from 'node:crypto';

export interface StripeEndpointProfile {
	endpointId: string;
	accountKey: string;
	connectedAccountId: string | null;
	livemode: boolean;
	apiVersion: string;
	secrets: string[];
}
export type InvoiceState = 'open' | 'payment_failed' | 'paid' | 'void' | 'uncollectible';
export interface StripeInvoiceEvidence {
	eventId: string;
	eventType: string;
	createdSeconds: number;
	accountKey: string;
	livemode: boolean;
	apiVersion: string;
	invoiceId: string;
	customerId: string;
	subscriptionId: string;
	currency: string;
	state: InvoiceState;
	amountDueMinor: number;
	amountPaidMinor: number;
	totalMinor: number;
	periodStart: number;
	periodEnd: number;
}
export interface InvoiceProjection {
	invoice: StripeInvoiceEvidence;
	reviewRequired: boolean;
}
const id = (v: unknown, prefix: string): v is string =>
	typeof v === 'string' && v.startsWith(prefix) && /^[a-zA-Z0-9_]{3,128}$/.test(v);
const int = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const record = (value: unknown): Record<string, unknown> | null =>
	value && typeof value === 'object' && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
function expandable(value: unknown, prefix: string) {
	const candidate = typeof value === 'string' ? value : record(value)?.id;
	return id(candidate, prefix) ? candidate : null;
}
function validSignatureInput(
	raw: Buffer,
	header: string,
	secrets: readonly string[],
	nowSeconds: number,
	toleranceSeconds: number,
) {
	return !(
		!Buffer.isBuffer(raw) ||
		raw.length < 1 ||
		raw.length > 1_048_576 ||
		typeof header !== 'string' ||
		header.length > 4096 ||
		!Array.isArray(secrets) ||
		secrets.length < 1 ||
		secrets.length > 8 ||
		secrets.some((s) => typeof s !== 'string' || s.length < 16 || s.length > 1024) ||
		!int(nowSeconds, 1, Number.MAX_SAFE_INTEGER) ||
		!int(toleranceSeconds, 1, 300)
	);
}
/** Stripe snapshot signatures authenticate timestamp + dot + exact raw bytes.
 * Multiple v1 values/keys support rotation; v0/debug metadata are ignored. */
export function verifyStripeWebhookSignature(
	raw: Buffer,
	header: string,
	secrets: readonly string[],
	nowSeconds = Math.floor(Date.now() / 1000),
	toleranceSeconds = 300,
) {
	if (!validSignatureInput(raw, header, secrets, nowSeconds, toleranceSeconds)) return false;
	let timestamp: string | null = null;
	const signatures: Buffer[] = [];
	for (const part of header.split(',')) {
		const entry = part.trim(),
			at = entry.indexOf('=');
		if (at === -1) continue;
		const key = entry.slice(0, at),
			value = entry.slice(at + 1);
		if (key === 't') {
			if (timestamp !== null || !/^[1-9]\d{0,15}$/.test(value)) return false;
			timestamp = value;
		} else if (key === 'v1' && /^[a-fA-F0-9]{64}$/.test(value)) {
			signatures.push(Buffer.from(value, 'hex'));
			if (signatures.length > 16) return false;
		}
	}
	if (
		!timestamp ||
		!signatures.length ||
		!Number.isSafeInteger(Number(timestamp)) ||
		Math.abs(nowSeconds - Number(timestamp)) > toleranceSeconds
	)
		return false;
	let matched = false;
	for (const secret of secrets) {
		const expected = createHmac('sha256', secret)
			.update(timestamp + '.', 'utf8')
			.update(raw)
			.digest();
		for (const candidate of signatures) matched = timingSafeEqual(expected, candidate) || matched;
	}
	return matched;
}
function readStripeEnvelope(raw: Buffer, profile: StripeEndpointProfile, nowSeconds: number) {
	const decoded = new TextDecoder('utf-8', { fatal: true }).decode(raw),
		event = record(JSON.parse(decoded));
	if (
		!event ||
		event.object !== 'event' ||
		!id(event.id, 'evt_') ||
		typeof event.type !== 'string' ||
		event.api_version !== profile.apiVersion ||
		event.livemode !== profile.livemode ||
		!int(event.created, 1, nowSeconds + 300) ||
		(profile.connectedAccountId === null
			? event.account !== undefined && event.account !== null
			: event.account !== profile.connectedAccountId)
	)
		throw new Error('Invalid Stripe event envelope.');
	return { event, eventId: event.id, eventType: event.type, createdSeconds: event.created };
}
function readInvoiceSnapshot(event: Record<string, unknown>, profile: StripeEndpointProfile) {
	const invoice = record(record(event.data)?.object);
	if (
		!invoice ||
		invoice.object !== 'invoice' ||
		!id(invoice.id, 'in_') ||
		invoice.livemode !== profile.livemode ||
		typeof invoice.currency !== 'string' ||
		!/^[a-z]{3}$/.test(invoice.currency) ||
		!int(invoice.amount_due, 0, 1_000_000_000_000) ||
		!int(invoice.amount_paid, 0, 1_000_000_000_000) ||
		!int(invoice.total, -1_000_000_000_000, 1_000_000_000_000) ||
		!int(invoice.period_start, 1, Number.MAX_SAFE_INTEGER) ||
		!int(invoice.period_end, invoice.period_start, Number.MAX_SAFE_INTEGER)
	)
		throw new Error('Invalid invoice snapshot.');
	return {
		invoice,
		invoiceId: invoice.id,
		currency: invoice.currency,
		amountDueMinor: invoice.amount_due,
		amountPaidMinor: invoice.amount_paid,
		totalMinor: invoice.total,
		periodStart: invoice.period_start,
		periodEnd: invoice.period_end,
	};
}
/** Normalize only supported invoice snapshot events from a pinned webhook
 * endpoint API version. Customer metadata and raw invoice text are discarded. */
export function parseStripeInvoiceEvidence(
	raw: Buffer,
	profile: StripeEndpointProfile,
	nowSeconds = Math.floor(Date.now() / 1000),
): StripeInvoiceEvidence | null {
	const { event, eventId, eventType, createdSeconds } = readStripeEnvelope(
		raw,
		profile,
		nowSeconds,
	);
	const supported = [
		'invoice.finalized',
		'invoice.paid',
		'invoice.payment_failed',
		'invoice.voided',
		'invoice.marked_uncollectible',
	];
	if (!supported.includes(eventType)) return null;
	const snapshot = readInvoiceSnapshot(event, profile);
	const { invoice } = snapshot;
	const customerId = expandable(invoice.customer, 'cus_');
	const legacy = expandable(invoice.subscription, 'sub_');
	const parent = record(invoice.parent),
		modern = expandable(record(parent?.subscription_details)?.subscription, 'sub_');
	if (!customerId || (legacy && modern && legacy !== modern))
		throw new Error('Invalid invoice customer or conflicting subscription identity.');
	const subscriptionId = legacy ?? modern;
	if (!subscriptionId) return null; // not a subscription invoice
	let state: InvoiceState;
	switch (eventType) {
		case 'invoice.paid':
			if (invoice.status !== 'paid') throw new Error('Paid event state mismatch.');
			state = 'paid';
			break;
		case 'invoice.voided':
			if (invoice.status !== 'void') throw new Error('Void event state mismatch.');
			state = 'void';
			break;
		case 'invoice.marked_uncollectible':
			if (invoice.status !== 'uncollectible') throw new Error('Uncollectible state mismatch.');
			state = 'uncollectible';
			break;
		case 'invoice.payment_failed':
			if (invoice.status !== 'open') throw new Error('Payment failure state mismatch.');
			state = 'payment_failed';
			break;
		default:
			if (invoice.status !== 'open' && invoice.status !== 'paid')
				throw new Error('Finalized invoice state mismatch.');
			state = invoice.status;
	}
	return {
		eventId,
		eventType,
		createdSeconds,
		accountKey: profile.accountKey,
		livemode: profile.livemode,
		apiVersion: profile.apiVersion,
		invoiceId: snapshot.invoiceId,
		customerId,
		subscriptionId,
		currency: snapshot.currency,
		state,
		amountDueMinor: snapshot.amountDueMinor,
		amountPaidMinor: snapshot.amountPaidMinor,
		totalMinor: snapshot.totalMinor,
		periodStart: snapshot.periodStart,
		periodEnd: snapshot.periodEnd,
	};
}
const terminal = (state: InvoiceState) => state === 'paid' || state === 'void';
function assertInvoiceIdentity(current: StripeInvoiceEvidence, next: StripeInvoiceEvidence) {
	if (
		current.accountKey !== next.accountKey ||
		current.livemode !== next.livemode ||
		current.invoiceId !== next.invoiceId ||
		current.customerId !== next.customerId ||
		current.subscriptionId !== next.subscriptionId ||
		current.currency !== next.currency
	)
		throw new Error('Invoice identity changed.');
}
/** Never regress a terminal invoice based on stale delivery. Conflicting
 * terminal evidence or newer incompatible nonterminal snapshots require
 * authoritative Stripe reconciliation, never guessed paid/void transitions. */
export function projectInvoice(
	previous: InvoiceProjection | null,
	next: StripeInvoiceEvidence,
): InvoiceProjection {
	if (!previous) return { invoice: next, reviewRequired: false };
	const current = previous.invoice;
	assertInvoiceIdentity(current, next);
	if (previous.reviewRequired) return previous;
	if (terminal(current.state)) {
		if (terminal(next.state) && next.state !== current.state)
			return { invoice: current, reviewRequired: true };
		if (!terminal(next.state)) {
			if (next.createdSeconds <= current.createdSeconds) return previous;
			return { invoice: current, reviewRequired: true };
		}
	}
	if (next.createdSeconds < current.createdSeconds) {
		return terminal(next.state) && !terminal(current.state)
			? { invoice: current, reviewRequired: true }
			: previous;
	}
	if (next.createdSeconds === current.createdSeconds) {
		if (terminal(next.state) && !terminal(current.state))
			return { invoice: next, reviewRequired: false };
		if (next.state === 'payment_failed' && current.state === 'open')
			return { invoice: next, reviewRequired: false };
		if (current.state === 'payment_failed' && next.state === 'open') return previous;
		if (
			next.state !== current.state ||
			next.amountPaidMinor !== current.amountPaidMinor ||
			next.amountDueMinor !== current.amountDueMinor ||
			next.totalMinor !== current.totalMinor
		)
			return { invoice: current, reviewRequired: true };
		return previous;
	}
	return { invoice: next, reviewRequired: false };
}
export function previewMeterMinorUnits(units: number, unitPriceMinor: number) {
	if (!int(units, 1, 1_000_000_000_000) || !int(unitPriceMinor, 0, 100_000_000))
		throw new Error('Invalid measured units or approved unit price.');
	return (BigInt(units) * BigInt(unitPriceMinor)).toString();
}
