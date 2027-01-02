import { createHash, createHmac, timingSafeEqual, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson, type Nrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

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
export const PORTFOLIO_DEDUP_MS = 7 * 24 * 60 * 60 * 1000;
export const PORTFOLIO_DLQ_MS = 72 * 60 * 60 * 1000;
export const WEBHOOK_MAX_SKEW_MS = 5 * 60 * 1000;
export interface PortfolioCloudEvent {
	specversion: '1.0';
	id: string;
	source: string;
	type: string;
	time: string;
	datacontenttype: 'application/json';
	traceparent: string;
	subject?: string;
	data: Nrj8nJson;
}
export interface WebhookScope {
	tenantId: string;
	sourceRepo: string;
	timestampMs: number;
	nonce: string;
}
const ref = (s: unknown): s is string => typeof s === 'string' && /^[A-Za-z0-9_.-]{1,160}$/.test(s);
const hex = (s: unknown): s is string => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
export const portfolioDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
export function validTraceparent(value: string) {
	const match = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/.exec(value);
	return !!match && match[1] !== '0'.repeat(32) && match[2] !== '0'.repeat(16);
}
export function validPortfolioType(value: string) {
	return (
		value.length <= 200 &&
		PORTFOLIO_PREFIXES.some((p) => value.startsWith(p)) &&
		/^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+$/.test(value)
	);
}
function signedBytes(scope: WebhookScope, raw: Buffer) {
	if (
		!ref(scope.tenantId) ||
		!ref(scope.sourceRepo) ||
		!Number.isSafeInteger(scope.timestampMs) ||
		scope.timestampMs < 1 ||
		!/^[a-f0-9]{32,64}$/.test(scope.nonce) ||
		!Buffer.isBuffer(raw) ||
		raw.length < 1 ||
		raw.length > 262144
	)
		throw Error('Invalid signed webhook scope.');
	return canonicalNrj8nJson([
		'nrj8n-f50-webhook-v1',
		scope.tenantId,
		scope.sourceRepo,
		scope.timestampMs,
		scope.nonce,
		createHash('sha256').update(raw).digest('hex'),
	]);
}
export function signPortfolioWebhook(scope: WebhookScope, raw: Buffer, secret: Buffer) {
	if (!Buffer.isBuffer(secret) || secret.length < 32)
		throw Error('Webhook signing key unavailable.');
	return createHmac('sha256', secret).update(signedBytes(scope, raw), 'utf8').digest('hex');
}
export function verifyPortfolioWebhook(
	scope: WebhookScope,
	raw: Buffer,
	signature: string,
	secret: Buffer,
	nowMs: number,
) {
	if (
		!Number.isSafeInteger(nowMs) ||
		Math.abs(nowMs - scope.timestampMs) > WEBHOOK_MAX_SKEW_MS ||
		!hex(signature) ||
		!timingSafeEqual(
			Buffer.from(signature, 'hex'),
			Buffer.from(signPortfolioWebhook(scope, raw, secret), 'hex'),
		)
	)
		throw Error('Webhook timestamp, scope or signature invalid.');
}
export function portfolioSubject(tenantId: string, type: string) {
	if (!ref(tenantId) || !validPortfolioType(type)) throw Error('Invalid portfolio tenant or type.');
	return 'nrj8n.' + portfolioDigest(['tenant', tenantId]).slice(0, 32) + '.' + type;
}
export function portfolioIdentity(
	tenantId: string,
	sourceRepo: string,
	event: PortfolioCloudEvent,
) {
	return portfolioDigest(['f50-source-id', tenantId, sourceRepo, event.source, event.id]);
}
export interface JetStreamBinding {
	tenantId: string;
	deliveryId: string;
	canonicalJobId: string;
	messageId: string;
	subject: string;
	eventDigest: string;
}
export interface JetStreamReceipt extends JetStreamBinding {
	stream: string;
	sequence: number;
	keyId: string;
	duplicate: boolean;
	durationMs: number;
}
function receiptBytes(r: JetStreamReceipt) {
	if (
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'deliveryId',
				'canonicalJobId',
				'messageId',
				'subject',
				'eventDigest',
				'stream',
				'sequence',
				'keyId',
				'duplicate',
				'durationMs',
			]
				.sort()
				.join(',') ||
		![r.tenantId, r.deliveryId, r.canonicalJobId, r.stream, r.keyId].every(ref) ||
		!hex(r.messageId) ||
		!hex(r.eventDigest) ||
		!/^nrj8n\.[a-f0-9]{32}\.[a-z0-9_.-]+$/.test(r.subject) ||
		!Number.isSafeInteger(r.sequence) ||
		r.sequence < 1 ||
		typeof r.duplicate !== 'boolean' ||
		!Number.isFinite(r.durationMs) ||
		r.durationMs < 0 ||
		r.durationMs > 3600000
	)
		throw Error('Invalid JetStream acknowledgement.');
	return Buffer.from(canonicalNrj8nJson(['nrj8n-f50-jetstream-v1', r]));
}
export function signJetStreamReceipt(r: JetStreamReceipt, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid JetStream signer.');
	return sign(null, receiptBytes(r), key).toString('hex');
}
export function verifyJetStreamReceipt(
	r: JetStreamReceipt,
	b: JetStreamBinding,
	signature: string,
	key: KeyObject,
) {
	if (
		Object.keys(b).some((k) => r[k as keyof JetStreamBinding] !== b[k as keyof JetStreamBinding]) ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, receiptBytes(r), key, Buffer.from(signature, 'hex'))
	)
		throw Error('JetStream receipt signature or scope invalid.');
	return r;
}
/** Native NATS driver can consume this structured request; never interpolate
 * caller wildcards or arbitrary URLs. JetStream ack/lookup is authoritative. */
export function buildJetStreamPublish(b: JetStreamBinding, event: PortfolioCloudEvent) {
	if (
		portfolioSubject(b.tenantId, event.type) !== b.subject ||
		portfolioDigest(event) !== b.eventDigest ||
		!validTraceparent(event.traceparent)
	)
		throw Error('Stored event or NATS subject mismatch.');
	return {
		subject: b.subject,
		bytes: Buffer.from(canonicalNrj8nJson(event), 'utf8'),
		headers: {
			'Nats-Msg-Id': b.messageId,
			'Content-Type': 'application/cloudevents+json',
			traceparent: event.traceparent,
		},
	};
}
