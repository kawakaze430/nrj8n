import {
	createHash,
	createHmac,
	timingSafeEqual,
	randomBytes,
	createCipheriv,
	createDecipheriv,
} from 'node:crypto';

export type EdgeProvider = 'slack' | 'stripe' | 'twilio' | 'generic_hmac';
export interface EdgeEndpointProfile {
	endpointId: string;
	tenantId: string;
	provider: EdgeProvider;
	region: string;
	stream: string;
	subject: string;
	workflowId: string;
	secrets: string[];
	active: boolean;
	slackTeamId?: string;
	slackAppId?: string;
	stripeAccountId?: string | null;
	stripeLivemode?: boolean;
	stripeApiVersion?: string;
	twilioAccountSid?: string;
	publicUrl?: string;
	twilioMode?: 'notification';
}
export interface EdgeIngressRequest {
	headers: Record<string, string | undefined>;
	rawBody: Buffer;
	contentType: string;
	canonicalUrl?: string;
}
export type VerifiedWebhook =
	| {
			kind: 'event';
			providerEventId: string;
			bodyDigest: string;
			contentType: 'application/json' | 'application/x-www-form-urlencoded';
	  }
	| { kind: 'challenge'; challenge: string };
export interface EdgeEncryptionKey {
	keyId: string;
	key: Buffer;
}
export interface EdgeEnvelope {
	keyId: string;
	nonce: string;
	tag: string;
	ciphertext: string;
}
export interface EdgeBinding {
	tenantId: string;
	endpointId: string;
	provider: EdgeProvider;
	region: string;
	stream: string;
	subject: string;
	workflowId: string;
	eventId: string;
	bodyDigest: string;
	contentType: string;
}
export interface RegionalPublishReceipt {
	messageId: string;
	region: string;
	stream: string;
	subject: string;
	sequence: string;
	envelopeDigest: string;
	persisted: true;
}
const id = (v: unknown, max = 128): v is string =>
	typeof v === 'string' && v.length <= max && /^[A-Za-z0-9_.:-]+$/.test(v);
const sid = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Z]{2}[a-fA-F0-9]{32}$/.test(v);
const hex = (v: unknown, n = 64): v is string =>
	typeof v === 'string' && v.length === n && /^[a-f0-9]*$/.test(v);
const rec = (v: unknown): Record<string, unknown> | null =>
	v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
const digest = (value: Buffer | string) => createHash('sha256').update(value).digest('hex');
const secureEqual = (a: Buffer, b: Buffer) => a.length === b.length && timingSafeEqual(a, b);
function matchHmac(
	secrets: readonly string[],
	algorithm: 'sha256' | 'sha1',
	message: Buffer,
	candidates: readonly Buffer[],
) {
	let matched = false;
	for (const key of secrets) {
		const expected = createHmac(algorithm, key).update(message).digest();
		for (const candidate of candidates) matched = secureEqual(expected, candidate) || matched;
	}
	return matched;
}
function timestamp(value: unknown, now: number) {
	return (
		typeof value === 'string' &&
		/^[1-9]\d{0,15}$/.test(value) &&
		Number.isSafeInteger(Number(value)) &&
		Number.isSafeInteger(now) &&
		now > 0 &&
		Math.abs(Number(value) - now) <= 300
	);
}
function validProfile(profile: EdgeEndpointProfile) {
	return (
		profile &&
		Object.is(profile.active, true) &&
		id(profile.endpointId) &&
		id(profile.tenantId) &&
		id(profile.workflowId) &&
		id(profile.region, 64) &&
		typeof profile.stream === 'string' &&
		/^[A-Za-z0-9_-]{1,128}$/.test(profile.stream) &&
		typeof profile.subject === 'string' &&
		/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){1,7}$/.test(profile.subject) &&
		['slack', 'stripe', 'twilio', 'generic_hmac'].includes(profile.provider) &&
		Array.isArray(profile.secrets) &&
		profile.secrets.length > 0 &&
		profile.secrets.length <= 8 &&
		profile.secrets.every((s) => typeof s === 'string' && s.length >= 16 && s.length <= 1024)
	);
}
function jsonBody(body: Buffer) {
	const object = rec(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)));
	if (!object) throw new Error('Invalid webhook JSON.');
	return object;
}
function signedSlack(
	profile: EdgeEndpointProfile,
	req: EdgeIngressRequest,
	now: number,
	bodyDigest: string,
): VerifiedWebhook {
	const ts = req.headers['x-slack-request-timestamp'],
		signature = req.headers['x-slack-signature'];
	if (
		!timestamp(ts, now) ||
		typeof signature !== 'string' ||
		!/^v0=[a-f0-9]{64}$/.test(signature) ||
		!matchHmac(
			profile.secrets,
			'sha256',
			Buffer.concat([Buffer.from('v0:' + ts + ':'), req.rawBody]),
			[Buffer.from(signature.slice(3), 'hex')],
		)
	)
		throw new Error('Invalid Slack signature.');
	if (req.contentType !== 'application/json') throw new Error('Unsupported Slack request mode.');
	const b = jsonBody(req.rawBody);
	if (b.type === 'url_verification') {
		if (typeof b.challenge !== 'string' || b.challenge.length < 1 || b.challenge.length > 512)
			throw new Error('Invalid Slack challenge.');
		return { kind: 'challenge', challenge: b.challenge };
	}
	if (
		b.type !== 'event_callback' ||
		!id(b.event_id) ||
		!id(profile.slackTeamId) ||
		!id(profile.slackAppId) ||
		b.team_id !== profile.slackTeamId ||
		b.api_app_id !== profile.slackAppId
	)
		throw new Error('Slack event scope mismatch.');
	return {
		kind: 'event',
		providerEventId: b.event_id,
		bodyDigest,
		contentType: 'application/json',
	};
}
function signedStripe(
	profile: EdgeEndpointProfile,
	req: EdgeIngressRequest,
	now: number,
	bodyDigest: string,
): VerifiedWebhook {
	const header = req.headers['stripe-signature'];
	if (typeof header !== 'string' || header.length > 4096)
		throw new Error('Invalid Stripe signature.');
	let ts: string | undefined;
	const signatures: Buffer[] = [];
	for (const pair of header.split(',')) {
		const [key, value] = pair.trim().split('=', 2);
		if (key === 't') {
			if (ts !== undefined || typeof value !== 'string' || !timestamp(value, now))
				throw new Error('Ambiguous or invalid Stripe timestamp.');
			ts = value;
		} else if (key === 'v1' && hex(value)) {
			signatures.push(Buffer.from(value, 'hex'));
			if (signatures.length > 16) throw new Error('Too many Stripe signatures.');
		}
	}
	if (
		!timestamp(ts, now) ||
		!signatures.length ||
		!matchHmac(
			profile.secrets,
			'sha256',
			Buffer.concat([Buffer.from(ts + '.'), req.rawBody]),
			signatures,
		) ||
		req.contentType !== 'application/json'
	)
		throw new Error('Invalid Stripe signature.');
	const b = jsonBody(req.rawBody);
	if (
		b.object !== 'event' ||
		!id(b.id) ||
		!b.id.startsWith('evt_') ||
		!id(profile.stripeApiVersion) ||
		b.api_version !== profile.stripeApiVersion ||
		typeof profile.stripeLivemode !== 'boolean' ||
		b.livemode !== profile.stripeLivemode ||
		(profile.stripeAccountId === null
			? b.account !== undefined && b.account !== null
			: !id(profile.stripeAccountId) || b.account !== profile.stripeAccountId)
	)
		throw new Error('Stripe event scope mismatch.');
	return { kind: 'event', providerEventId: b.id, bodyDigest, contentType: 'application/json' };
}
function signedGeneric(
	profile: EdgeEndpointProfile,
	req: EdgeIngressRequest,
	now: number,
	bodyDigest: string,
): VerifiedWebhook {
	const ts = req.headers['x-nrj-webhook-timestamp'],
		nonce = req.headers['x-nrj-webhook-nonce'],
		signature = req.headers['x-nrj-webhook-signature'];
	if (
		!timestamp(ts, now) ||
		!id(nonce) ||
		nonce.length < 16 ||
		typeof signature !== 'string' ||
		!/^v1=[a-f0-9]{64}$/.test(signature) ||
		!matchHmac(
			profile.secrets,
			'sha256',
			Buffer.concat([
				Buffer.from('v1:' + profile.endpointId + ':' + ts + ':' + nonce + ':'),
				req.rawBody,
			]),
			[Buffer.from(signature.slice(3), 'hex')],
		)
	)
		throw new Error('Invalid generic HMAC signature.');
	if (
		req.contentType !== 'application/json' &&
		req.contentType !== 'application/x-www-form-urlencoded'
	)
		throw new Error('Unsupported generic webhook body.');
	return { kind: 'event', providerEventId: nonce, bodyDigest, contentType: req.contentType };
}
function trustedTwilioUrl(
	profile: EdgeEndpointProfile,
	req: EdgeIngressRequest,
	bodyDigest: string,
) {
	if (!profile.publicUrl || typeof req.canonicalUrl !== 'string' || req.canonicalUrl.length > 2048)
		throw new Error('Missing trusted Twilio public URL.');
	const base = new URL(profile.publicUrl);
	if (
		base.protocol !== 'https:' ||
		base.username ||
		base.password ||
		base.hash ||
		base.searchParams.has('bodySHA256')
	)
		throw new Error('Invalid configured Twilio URL.');
	const expected =
		req.contentType === 'application/json'
			? profile.publicUrl +
				(profile.publicUrl.includes('?') ? '&' : '?') +
				'bodySHA256=' +
				bodyDigest
			: profile.publicUrl;
	if (req.canonicalUrl !== expected)
		throw new Error('Twilio canonical URL or bodySHA256 mismatch.');
	return expected;
}
function parseUniqueForm(raw: Buffer) {
	const decoded = new TextDecoder('utf-8', { fatal: true }).decode(raw);
	if (/%(?![a-fA-F0-9]{2})/.test(decoded)) throw new Error('Invalid form encoding.');
	const values = new Map<string, string>();
	for (const [key, value] of new URLSearchParams(decoded)) {
		if (
			!id(key) ||
			values.has(key) ||
			value.includes('\uFFFD') ||
			value.length > 32768 ||
			values.size >= 200
		)
			throw new Error('Ambiguous Twilio form fields.');
		values.set(key, value);
	}
	return values;
}
function signedTwilio(
	profile: EdgeEndpointProfile,
	req: EdgeIngressRequest,
	bodyDigest: string,
): VerifiedWebhook {
	const signature = req.headers['x-twilio-signature'];
	if (
		profile.twilioMode !== 'notification' ||
		typeof signature !== 'string' ||
		!/^[A-Za-z0-9+/]{27}=$/.test(signature) ||
		!sid(profile.twilioAccountSid) ||
		!profile.twilioAccountSid.startsWith('AC')
	)
		throw new Error('Invalid Twilio signature.');
	const url = trustedTwilioUrl(profile, req, bodyDigest);
	let data: Record<string, unknown>,
		signed = url;
	if (req.contentType === 'application/json') data = jsonBody(req.rawBody);
	else if (req.contentType === 'application/x-www-form-urlencoded') {
		const fields = parseUniqueForm(req.rawBody);
		data = Object.fromEntries(fields);
		signed += [...fields]
			.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
			.map(([key, value]) => key + value)
			.join('');
	} else throw new Error('Unsupported Twilio request mode.');
	if (
		!matchHmac(profile.secrets, 'sha1', Buffer.from(signed, 'utf8'), [
			Buffer.from(signature, 'base64'),
		]) ||
		data.AccountSid !== profile.twilioAccountSid
	)
		throw new Error('Twilio signature or account mismatch.');
	const eventSid = data.MessageSid ?? data.SmsSid ?? data.CallSid;
	if (!sid(eventSid)) throw new Error('Unsupported Twilio event identity.');
	// Twilio does not sign a general request timestamp. Durable body identity
	// deduplication is required; different signed status callbacks of one SID
	// must remain distinct. Unsupported/ambiguous modes require official SDK.
	return {
		kind: 'event',
		providerEventId: bodyDigest + '-' + eventSid,
		bodyDigest,
		contentType: req.contentType,
	};
}
export function verifySignedWebhook(
	profile: EdgeEndpointProfile,
	req: EdgeIngressRequest,
	now = Math.floor(Date.now() / 1000),
): VerifiedWebhook {
	if (
		!validProfile(profile) ||
		!req ||
		!Buffer.isBuffer(req.rawBody) ||
		req.rawBody.length < 1 ||
		req.rawBody.length > 1_048_576 ||
		!req.headers ||
		typeof req.headers !== 'object'
	)
		throw new Error('Invalid edge endpoint or request.');
	const bodyDigest = digest(req.rawBody);
	switch (profile.provider) {
		case 'slack':
			return signedSlack(profile, req, now, bodyDigest);
		case 'stripe':
			return signedStripe(profile, req, now, bodyDigest);
		case 'generic_hmac':
			return signedGeneric(profile, req, now, bodyDigest);
		case 'twilio':
			return signedTwilio(profile, req, bodyDigest);
	}
}
export function edgeEventId(profile: EdgeEndpointProfile, providerEventId: string) {
	if (!id(providerEventId, 160)) throw new Error('Invalid verified provider event id.');
	return digest(
		JSON.stringify([
			'nrj8n-f75-event-v1',
			profile.tenantId,
			profile.endpointId,
			profile.provider,
			providerEventId,
		]),
	);
}
function aad(binding: EdgeBinding, keyId: string) {
	return Buffer.from(
		JSON.stringify([
			'nrj8n-f75-payload-v1',
			binding.tenantId,
			binding.endpointId,
			binding.provider,
			binding.region,
			binding.stream,
			binding.subject,
			binding.workflowId,
			binding.eventId,
			binding.bodyDigest,
			binding.contentType,
			keyId,
		]),
		'utf8',
	);
}
function validKey(key: EdgeEncryptionKey) {
	return key && id(key.keyId) && Buffer.isBuffer(key.key) && key.key.length === 32;
}
export function sealEdgePayload(
	raw: Buffer,
	binding: EdgeBinding,
	key: EdgeEncryptionKey,
): EdgeEnvelope {
	if (!validKey(key) || !Buffer.isBuffer(raw) || digest(raw) !== binding.bodyDigest)
		throw new Error('Invalid edge payload encryption scope.');
	const nonce = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', key.key, nonce);
	cipher.setAAD(aad(binding, key.keyId));
	const ciphertext = Buffer.concat([cipher.update(raw), cipher.final()]);
	return {
		keyId: key.keyId,
		nonce: nonce.toString('hex'),
		tag: cipher.getAuthTag().toString('hex'),
		ciphertext: ciphertext.toString('base64'),
	};
}
export function openEdgePayload(
	envelope: EdgeEnvelope,
	binding: EdgeBinding,
	key: EdgeEncryptionKey,
) {
	if (
		!validKey(key) ||
		!envelope ||
		envelope.keyId !== key.keyId ||
		!hex(envelope.nonce, 24) ||
		!hex(envelope.tag, 32) ||
		typeof envelope.ciphertext !== 'string' ||
		envelope.ciphertext.length > 1_398_104
	)
		throw new Error('Invalid edge payload envelope.');
	const decipher = createDecipheriv('aes-256-gcm', key.key, Buffer.from(envelope.nonce, 'hex'));
	decipher.setAAD(aad(binding, key.keyId));
	decipher.setAuthTag(Buffer.from(envelope.tag, 'hex'));
	const raw = Buffer.concat([
		decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
		decipher.final(),
	]);
	if (digest(raw) !== binding.bodyDigest) throw new Error('Edge payload digest mismatch.');
	return raw;
}
export function envelopeDigest(envelope: EdgeEnvelope) {
	return digest(
		JSON.stringify([envelope.keyId, envelope.nonce, envelope.tag, envelope.ciphertext]),
	);
}
export function verifyRegionalReceipt(
	expected: { binding: EdgeBinding; messageId: string; envelopeDigest: string },
	receipt: RegionalPublishReceipt,
) {
	if (
		!receipt ||
		receipt.messageId !== expected.messageId ||
		receipt.region !== expected.binding.region ||
		receipt.stream !== expected.binding.stream ||
		receipt.subject !== expected.binding.subject ||
		receipt.envelopeDigest !== expected.envelopeDigest ||
		!Object.is(receipt.persisted, true) ||
		typeof receipt.sequence !== 'string' ||
		!/^[1-9]\d{0,19}$/.test(receipt.sequence) ||
		BigInt(receipt.sequence) > 18446744073709551615n
	)
		throw new Error('Invalid durable regional publish acknowledgement.');
	return {
		messageId: receipt.messageId,
		region: receipt.region,
		stream: receipt.stream,
		subject: receipt.subject,
		sequence: receipt.sequence,
		envelopeDigest: receipt.envelopeDigest,
		persisted: true as const,
	};
}
