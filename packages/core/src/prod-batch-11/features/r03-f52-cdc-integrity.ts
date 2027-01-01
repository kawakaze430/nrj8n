import { createHash } from 'node:crypto';

export const CDC_DOCUMENT_BYTES = 64 * 1024;
export const cdcTextDigest = (text: string) =>
	createHash('sha256').update(text, 'utf8').digest('hex');

export function normalizeWalLsn(value: string) {
	if (!/^[0-9a-fA-F]{1,8}\/[0-9a-fA-F]{1,8}$/.test(value))
		throw new Error('Invalid PostgreSQL WAL LSN.');
	const [upper, lower] = value.split('/');
	if (upper === undefined || lower === undefined) throw new Error('Invalid PostgreSQL WAL LSN.');
	const hi = BigInt('0x' + upper),
		lo = BigInt('0x' + lower);
	return {
		canonical: `${hi.toString(16).toUpperCase()}/${lo.toString(16).toUpperCase()}`,
		position: (hi << 32n) | lo,
	};
}
export function validateCdcCursorPair(source: string, from: string, to: string) {
	if (
		typeof from !== 'string' ||
		typeof to !== 'string' ||
		!from.trim() ||
		!to.trim() ||
		from.length > 512 ||
		to.length > 512 ||
		from.includes('\0') ||
		to.includes('\0') ||
		/[\r\n]/.test(from + to)
	)
		throw new Error('Invalid connector cursor.');
	if (source === 'postgres_wal') {
		const start = normalizeWalLsn(from),
			end = normalizeWalLsn(to);
		if (end.position <= start.position) throw new Error('WAL offset must advance.');
		return { from: start.canonical, to: end.canonical };
	}
	if (from === to) throw new Error('Connector cursor must advance.');
	return { from, to };
}
export function normalizeR22AclTags(tags: unknown) {
	if (
		!Array.isArray(tags) ||
		tags.length < 1 ||
		tags.length > 64 ||
		tags.some((tag) => typeof tag !== 'string' || !/^[A-Za-z0-9_.:-]{2,128}$/.test(tag))
	)
		throw new Error('Valid authoritative R22 ACL tags required.');
	return [...new Set(tags as string[])].sort();
}
function luhn(value: string) {
	const digits = value.replace(/[^0-9]/g, '');
	if (digits.length < 13 || digits.length > 19 || /^([0-9])\1+$/.test(digits)) return false;
	let sum = 0,
		twice = false;
	for (let i = digits.length - 1; i >= 0; i -= 1) {
		const digit = Number(digits[i]);
		let add = digit * (twice ? 2 : 1);
		if (add > 9) add -= 9;
		sum += add;
		twice = !twice;
	}
	return sum % 10 === 0;
}

/** Defense in depth only. The trusted DLP policy is mandatory; these known
 * token/PII patterns cannot establish general PHI/PII recall or safety. */
export function scrubKnownSensitiveText(text: string) {
	if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > CDC_DOCUMENT_BYTES)
		throw new RangeError('CDC text exceeds 64 KiB.');
	let redactedCount = 0;
	function replace(input: string, pattern: RegExp, label: string) {
		return input.replace(pattern, () => {
			redactedCount += 1;
			return label;
		});
	}
	let result = replace(
		text,
		/-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]{0,16000}?-----END [A-Z ]{0,40}PRIVATE KEY-----/g,
		'[REDACTED_PRIVATE_KEY]',
	);
	result = replace(
		result,
		/\b(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16})\b/g,
		'[REDACTED_TOKEN]',
	);
	result = replace(result, /\b(?:Bearer[ \t]+[A-Za-z0-9._~+/=-]{12,})\b/gi, '[REDACTED_BEARER]');
	result = replace(
		result,
		/\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g,
		'[REDACTED_JWT]',
	);
	result = replace(
		result,
		/\b(?:api[_ -]?key|access[_ -]?token|password|secret)[ \t]*[:=][ \t]*["']?[^\s"',;}{]{6,256}["']?/gi,
		'[REDACTED_CREDENTIAL]',
	);
	result = replace(
		result,
		/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
		'[REDACTED_EMAIL]',
	);
	result = replace(result, /\b\d{3}-\d{2}-\d{4}\b/g, '[REDACTED_SSN]');
	result = result.replace(/\b(?:\d[ -]?){13,19}\b/g, (value) => {
		if (!luhn(value)) return value;
		redactedCount += 1;
		return '[REDACTED_CARD]';
	});
	result = replace(
		result,
		/(?:\+\d{1,3}[ -]?)?(?:\(\d{3}\)[ -]?|\b\d{3}[ -])\d{3}[ -]\d{4}\b/g,
		'[REDACTED_PHONE]',
	);
	if (Buffer.byteLength(result, 'utf8') > CDC_DOCUMENT_BYTES)
		throw new RangeError('Redacted CDC document exceeds 64 KiB.');
	return { text: result, redactedCount };
}

export interface TrustedDlpResult {
	safe: true;
	policyVersion: string;
	inputDigest: string;
	outputDigest: string;
	text: string;
	redactedCount: number;
}
export function validateDlpResult(original: string, raw: unknown) {
	if (typeof original !== 'string' || Buffer.byteLength(original, 'utf8') > CDC_DOCUMENT_BYTES)
		throw new RangeError('Invalid CDC document content.');
	if (!raw || typeof raw !== 'object' || Array.isArray(raw))
		throw new Error('Trusted DLP result unavailable.');
	const x = raw as Record<string, unknown>;
	if (
		x.safe !== true ||
		typeof x.policyVersion !== 'string' ||
		!x.policyVersion.trim() ||
		x.policyVersion.length > 128 ||
		typeof x.text !== 'string' ||
		Buffer.byteLength(x.text, 'utf8') > CDC_DOCUMENT_BYTES ||
		x.inputDigest !== cdcTextDigest(original) ||
		x.outputDigest !== cdcTextDigest(x.text) ||
		typeof x.redactedCount !== 'number' ||
		!Number.isSafeInteger(x.redactedCount) ||
		x.redactedCount < 0 ||
		x.redactedCount > CDC_DOCUMENT_BYTES
	)
		throw new Error('DLP evidence or content integrity failed.');
	const baseline = scrubKnownSensitiveText(x.text);
	return {
		text: baseline.text,
		redactedCount: x.redactedCount + baseline.redactedCount,
		outputDigest: cdcTextDigest(baseline.text),
		policyVersion: x.policyVersion,
	};
}
