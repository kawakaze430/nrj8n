import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';

export type EntityType =
	| 'ssn'
	| 'credit_card'
	| 'api_key'
	| 'email'
	| 'phi'
	| 'person'
	| 'phone'
	| 'address'
	| 'account';
export interface EntitySpan {
	start: number;
	end: number;
	type: EntityType;
}
export interface RedactionRange {
	start: number;
	end: number;
	types: EntityType[];
}
export interface DlpKey {
	id: string;
	key: Buffer;
}
export interface DlpSealedValue {
	algorithm: 'AES-256-GCM';
	keyId: string;
	ivHex: string;
	tagHex: string;
	ciphertextHex: string;
}
export interface DlpBinding {
	tenantId: string;
	workflowId: string;
	destinationType: string;
	runId: string;
	itemId: string;
	expiresAtMs: number;
}
const supported = new Set<EntityType>([
	'ssn',
	'credit_card',
	'api_key',
	'email',
	'phi',
	'person',
	'phone',
	'address',
	'account',
]);
const reserved = /\[\[NRJ8N_VAULT:/i;
function validText(text: string) {
	if (typeof text !== 'string' || !text || Buffer.byteLength(text, 'utf8') > 65_536)
		throw new RangeError('DLP payload size invalid.');
}
export function unsafeEncoding(text: string) {
	validText(text);
	// Conservative fail-closed for invisible/format controls and compatibility
	// glyphs until a verified normalization/offset mapping is available.
	return reserved.test(text) || /\p{Cf}/u.test(text) || text.normalize('NFKC') !== text;
}
export function passesLuhn(value: string) {
	const digits = value.replace(/[ -]/g, '');
	if (!/^\d{13,19}$/.test(digits) || /^([0-9])\1+$/.test(digits)) return false;
	let sum = 0,
		double = false;
	for (let i = digits.length - 1; i >= 0; i--) {
		let n = Number(digits[i]);
		if (double) {
			n *= 2;
			if (n > 9) n -= 9;
		}
		sum += n;
		double = !double;
	}
	return sum % 10 === 0;
}
const patterns: Array<{ type: EntityType; regex: RegExp; check?: (match: string) => boolean }> = [
	{ type: 'ssn', regex: /(?<!\d)\d{3}[ -]\d{2}[ -]\d{4}(?!\d)/g },
	{
		type: 'api_key',
		regex:
			/\b(?:sk-[a-zA-Z0-9_-]{12,}|gh[pousr]_[a-zA-Z0-9_]{16,}|github_pat_[a-zA-Z0-9_]{18,}|(?:AKIA|ASIA)[A-Z0-9]{16}|Bearer[ \t]+[a-zA-Z0-9._~+/-]{8,}={0,2})/gi,
	},
	{
		type: 'api_key',
		regex:
			/\b(?:api[-_ ]?key|access[-_ ]?token|secret[-_ ]?key|password|authorization)\s*[:=]\s*(?:"[^"\r\n]{1,4096}"|'[^'\r\n]{1,4096}'|[^\s,;}{]{3,4096})/gi,
	},
	{
		type: 'api_key',
		regex:
			/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|$)/g,
	},
	{ type: 'api_key', regex: /\beyJ[a-zA-Z0-9_-]{4,}\.[a-zA-Z0-9_-]{4,}\.[a-zA-Z0-9_-]{4,}\b/g },
	{ type: 'email', regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\b/g },
	{ type: 'phi', regex: /\b(?:MRN[- :]+\d{4,16}|ICD(?:-?10)?\s*:\s*[A-Z]\d{2}(?:\.\d{1,4})?)\b/gi },
	{ type: 'phone', regex: /(?<!\d)(?:\+1[ -]?)?\(?\d{3}\)?[ -]\d{3}[ -]\d{4}(?!\d)/g },
];
/** Evaluate bounded PAN candidates independently at digit-group starts. A
 * rejected greedy 19-digit run can include a preceding SSN or account
 * number, and must never consume the start of the real card. */
function cardSpans(text: string): EntitySpan[] {
	const spans: EntitySpan[] = [];
	const digit = (char: string | undefined) => char !== undefined && char >= '0' && char <= '9';
	for (let start = 0; start < text.length; start++) {
		if (!digit(text[start]) || digit(text[start - 1])) continue;
		let end = start;
		let digits = 0;
		while (end < text.length && digits < 19) {
			if (!digit(text[end])) break;
			end++;
			digits++;
			if (digits >= 13 && !digit(text[end]) && passesLuhn(text.slice(start, end))) {
				spans.push({ start, end, type: 'credit_card' });
				if (spans.length > 1024) throw new RangeError('DLP finding limit exceeded.');
			}
			if (text[end] === ' ' || text[end] === '-') end++;
		}
	}
	return spans;
}

export function deterministicSpans(text: string): EntitySpan[] {
	validText(text);
	const found: EntitySpan[] = cardSpans(text);
	for (const p of patterns) {
		for (const match of text.matchAll(p.regex)) {
			if (p.check && !p.check(match[0])) continue;
			if (match.index === undefined) throw new Error('DLP match offset unavailable.');
			found.push({ start: match.index, end: match.index + match[0].length, type: p.type });
			if (found.length > 1024) throw new RangeError('DLP finding limit exceeded.');
		}
	}
	return found;
}
function boundary(text: string, index: number) {
	return (
		index === 0 ||
		index === text.length ||
		!(
			text.charCodeAt(index - 1) >= 0xd800 &&
			text.charCodeAt(index - 1) <= 0xdbff &&
			text.charCodeAt(index) >= 0xdc00 &&
			text.charCodeAt(index) <= 0xdfff
		)
	);
}
/** Merge all overlapping original-text intervals before replacement; never
 * allow a later regex to rewrite token markers or leak overlap fragments. */
export function mergeDlpSpans(text: string, spans: readonly EntitySpan[]): RedactionRange[] {
	validText(text);
	if (!Array.isArray(spans) || spans.length > 1024) throw new RangeError('Invalid DLP span count.');
	const sorted = spans
		.map((s) => {
			if (
				!s ||
				!Number.isSafeInteger(s.start) ||
				!Number.isSafeInteger(s.end) ||
				s.start < 0 ||
				s.end > s.start + 65_536 ||
				s.end > text.length ||
				s.end <= s.start ||
				!boundary(text, s.start) ||
				!boundary(text, s.end) ||
				!supported.has(s.type)
			)
				throw new RangeError('Invalid DLP finding.');
			return { ...s };
		})
		.sort((a, b) => a.start - b.start || b.end - a.end || a.type.localeCompare(b.type));
	const ranges: RedactionRange[] = [];
	for (const span of sorted) {
		const last = ranges[ranges.length - 1];
		if (last && span.start < last.end) {
			last.end = Math.max(last.end, span.end);
			last.types = Array.from(new Set([...last.types, span.type])).sort();
		} else ranges.push({ start: span.start, end: span.end, types: [span.type] });
	}
	return ranges;
}
export function applyDlpRanges(
	text: string,
	ranges: readonly RedactionRange[],
	tokenFactory: ((range: RedactionRange, value: string) => string) | null,
) {
	validText(text);
	let last = 0;
	const parts: string[] = [],
		types = new Set<EntityType>(),
		tokens = new Set<string>();
	for (const range of ranges) {
		if (
			range.start < last ||
			range.end <= range.start ||
			range.end > text.length ||
			!range.types.length ||
			range.types.some((t) => !supported.has(t))
		)
			throw new Error('Invalid merged DLP range.');
		const value = text.slice(range.start, range.end);
		const replacement = tokenFactory
			? tokenFactory(range, value)
			: '[REDACTED:' + range.types.join('+') + ']';
		if (
			tokenFactory &&
			(!/^\[\[NRJ8N_VAULT:[a-f0-9-]{36}\]\]$/.test(replacement) || tokens.has(replacement))
		)
			throw new Error('Invalid or duplicate opaque DLP token.');
		tokens.add(replacement);
		range.types.forEach((type) => types.add(type));
		parts.push(text.slice(last, range.start), replacement);
		last = range.end;
	}
	parts.push(text.slice(last));
	const sanitized = parts.join('');
	if (Buffer.byteLength(sanitized, 'utf8') > 131_072)
		throw new Error('DLP sanitized size limit exceeded.');
	return { sanitized, redactedEntityCount: ranges.length, entityTypes: Array.from(types).sort() };
}
function aad(binding: DlpBinding, keyId: string) {
	for (const field of [
		binding.tenantId,
		binding.workflowId,
		binding.destinationType,
		binding.runId,
		binding.itemId,
		keyId,
	]) {
		if (
			typeof field !== 'string' ||
			!field ||
			Buffer.byteLength(field, 'utf8') > 255 ||
			field.includes('\0')
		)
			throw new Error('Invalid DLP cryptographic context.');
	}
	if (!Number.isSafeInteger(binding.expiresAtMs) || binding.expiresAtMs < 1)
		throw new Error('Invalid DLP expiry.');
	return Buffer.from(
		JSON.stringify([
			'nrj8n-dlp-v1',
			binding.tenantId,
			binding.workflowId,
			binding.destinationType,
			binding.runId,
			binding.itemId,
			binding.expiresAtMs,
			keyId,
		]),
		'utf8',
	);
}
function checkKey(key: DlpKey) {
	if (!key || !Buffer.isBuffer(key.key) || key.key.length !== 32)
		throw new Error('Invalid DLP key.');
}
function decode(v: string, min: number, max: number) {
	if (
		typeof v !== 'string' ||
		v.length % 2 !== 0 ||
		v.length < min * 2 ||
		v.length > max * 2 ||
		!/^[a-f0-9]+$/.test(v)
	)
		throw new Error('Invalid DLP envelope.');
	return Buffer.from(v, 'hex');
}
export function sealDlpValue(value: Buffer, key: DlpKey, binding: DlpBinding): DlpSealedValue {
	checkKey(key);
	if (!Buffer.isBuffer(value) || value.length < 1 || value.length > 131_072)
		throw new Error('Invalid DLP sealed size.');
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', key.key, iv);
	cipher.setAAD(aad(binding, key.id));
	const encrypted = Buffer.concat([cipher.update(value), cipher.final()]);
	return {
		algorithm: 'AES-256-GCM',
		keyId: key.id,
		ivHex: iv.toString('hex'),
		tagHex: cipher.getAuthTag().toString('hex'),
		ciphertextHex: encrypted.toString('hex'),
	};
}
export function openDlpValue(
	value: DlpSealedValue,
	key: DlpKey,
	binding: DlpBinding,
	now: number,
): Buffer {
	checkKey(key);
	if (
		!Number.isSafeInteger(now) ||
		now < 1 ||
		now >= binding.expiresAtMs ||
		value.algorithm !== 'AES-256-GCM' ||
		value.keyId !== key.id
	)
		throw new Error('DLP value expired or key mismatch.');
	const decipher = createDecipheriv('aes-256-gcm', key.key, decode(value.ivHex, 12, 12));
	decipher.setAAD(aad(binding, key.id));
	decipher.setAuthTag(decode(value.tagHex, 16, 16));
	return Buffer.concat([
		decipher.update(decode(value.ciphertextHex, 1, 131_072)),
		decipher.final(),
	]);
}
export function dlpRequestDigest(
	text: string,
	tenantId: string,
	actorId: string,
	workflowId: string,
	destinationType: string,
	key: Buffer,
) {
	if (typeof text !== 'string' || !text || Buffer.byteLength(text, 'utf8') > 262_144)
		throw new RangeError('Invalid DLP request size.');
	if (
		!Buffer.isBuffer(key) ||
		key.length !== 32 ||
		![tenantId, actorId, workflowId, destinationType].every(
			(v) => typeof v === 'string' && v.length > 0 && Buffer.byteLength(v) <= 255,
		)
	)
		throw new Error('Invalid DLP request identity.');
	return createHmac('sha256', key)
		.update(
			JSON.stringify(['nrj8n-dlp-request-v1', tenantId, actorId, workflowId, destinationType]),
		)
		.update('\0')
		.update(text, 'utf8')
		.digest('hex');
}
