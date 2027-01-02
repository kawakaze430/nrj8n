import { createHash, createHmac, timingSafeEqual, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
const hex = (v: unknown, n: number) =>
	typeof v === 'string' && v.length === n && /^[a-f0-9]+$/.test(v);
export const emailDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
export function validMailDomain(domain: string) {
	return (
		domain.length <= 253 &&
		domain === domain.toLowerCase() &&
		domain.split('.').length > 1 &&
		/[a-z]/.test(domain.split('.').at(-1) ?? '') &&
		domain.split('.').every((x) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))
	);
}
export interface ReplyBinding {
	tenantId: string;
	messageId: string;
	recipientRef: string;
	nonce: string;
	expiresAtMs: number;
	replyDomain: string;
}
export function replyAlias(b: ReplyBinding, key: Buffer) {
	if (
		!Buffer.isBuffer(key) ||
		key.length < 32 ||
		!hex(b.nonce, 32) ||
		!validMailDomain(b.replyDomain) ||
		!Number.isSafeInteger(b.expiresAtMs)
	)
		throw Error('Invalid reply binding.');
	const mac = createHmac('sha256', key)
		.update(canonicalNrj8nJson(['f26-reply-v1', b]))
		.digest('hex')
		.slice(0, 24);
	return 'reply+' + b.nonce + '.' + mac + '@' + b.replyDomain;
}
export function verifyReplyAlias(alias: string, b: ReplyBinding, key: Buffer, now: number) {
	const expected = replyAlias(b, key);
	if (
		!Number.isSafeInteger(now) ||
		now >= b.expiresAtMs ||
		Buffer.byteLength(alias, 'utf8') !== Buffer.byteLength(expected, 'utf8') ||
		!timingSafeEqual(Buffer.from(alias, 'utf8'), Buffer.from(expected, 'utf8'))
	)
		throw Error('Reply alias invalid or expired.');
}
export function signInboundMail(tenantId: string, timestampMs: number, raw: Buffer, key: Buffer) {
	if (
		!Buffer.isBuffer(key) ||
		key.length < 32 ||
		!Number.isSafeInteger(timestampMs) ||
		!Buffer.isBuffer(raw) ||
		raw.length < 1 ||
		raw.length > 65536
	)
		throw Error('Invalid inbound webhook.');
	return createHmac('sha256', key)
		.update(
			canonicalNrj8nJson([
				'f26-inbound-v1',
				tenantId,
				timestampMs,
				createHash('sha256').update(raw).digest('hex'),
			]),
		)
		.digest('hex');
}
export function verifyInboundMail(
	tenantId: string,
	timestampMs: number,
	raw: Buffer,
	signature: string,
	key: Buffer,
	now: number,
) {
	if (
		!Number.isSafeInteger(now) ||
		Math.abs(now - timestampMs) > 300000 ||
		!hex(signature, 64) ||
		!timingSafeEqual(
			Buffer.from(signature, 'hex'),
			Buffer.from(signInboundMail(tenantId, timestampMs, raw, key), 'hex'),
		)
	)
		throw Error('Inbound webhook signature or timestamp invalid.');
}
export interface RelayBinding {
	tenantId: string;
	messageId: string;
	profileDigest: string;
	contentDigest: string;
	replyAliasDigest: string;
	operationId: string;
}
export interface RelayReceipt extends RelayBinding {
	keyId: string;
	providerMessageRef: string;
	dkimAlgorithm: 'rsa-sha256' | 'ed25519-sha256';
	dkimAligned: true;
	mtaStsEnforced: true;
	enqueueDurationMs: number;
}
function bytes(r: RelayReceipt) {
	if (
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'messageId',
				'profileDigest',
				'contentDigest',
				'replyAliasDigest',
				'operationId',
				'keyId',
				'providerMessageRef',
				'dkimAlgorithm',
				'dkimAligned',
				'mtaStsEnforced',
				'enqueueDurationMs',
			]
				.sort()
				.join(',') ||
		![r.profileDigest, r.contentDigest, r.replyAliasDigest, r.operationId].every((x) =>
			hex(x, 64),
		) ||
		!['rsa-sha256', 'ed25519-sha256'].includes(r.dkimAlgorithm) ||
		!Object.is(r.dkimAligned, true) ||
		!Object.is(r.mtaStsEnforced, true) ||
		!Number.isFinite(r.enqueueDurationMs) ||
		r.enqueueDurationMs < 0 ||
		r.enqueueDurationMs > 3600000
	)
		throw Error('Invalid R25 relay evidence.');
	return Buffer.from(canonicalNrj8nJson(['f26-r25-relay-v1', r]));
}
export function signRelayReceipt(r: RelayReceipt, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid relay signer.');
	return sign(null, bytes(r), key).toString('hex');
}
export function verifyRelayReceipt(
	r: RelayReceipt,
	b: RelayBinding,
	signature: string,
	key: KeyObject,
) {
	if (
		Object.keys(b).some((k) => r[k as keyof RelayBinding] !== b[k as keyof RelayBinding]) ||
		!hex(signature, 128) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, bytes(r), key, Buffer.from(signature, 'hex'))
	)
		throw Error('Relay receipt scope or signature invalid.');
}
