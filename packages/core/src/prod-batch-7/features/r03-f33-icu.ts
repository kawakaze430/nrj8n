import { createHash } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';
import {
	canonicalLocale,
	parseIcuMessage,
	messageSignature,
	resolveTextDirection,
	validIcuKey,
	validateCompiledLocale,
	type CompiledLocale,
} from 'n8n-workflow';
export {
	parseIcuMessage,
	messageSignature,
	resolveTextDirection,
	renderIcuMessage,
	renderCompiledLocale,
	validIcuKey,
	type CompiledLocale,
} from 'n8n-workflow';
export function compileIcuBundle(
	base: Record<string, string>,
	overrides: Record<string, string>,
	locale: string,
	baseLocale: string,
	baseRevision: string,
) {
	if (
		!base ||
		typeof base !== 'object' ||
		Array.isArray(base) ||
		!overrides ||
		typeof overrides !== 'object' ||
		Array.isArray(overrides)
	)
		throw Error('Invalid locale catalog maps.');
	const target = canonicalLocale(locale),
		fallback = canonicalLocale(baseLocale),
		keys = Object.keys(base).sort(),
		over = Object.keys(overrides);
	if (
		!keys.length ||
		keys.length > 512 ||
		!/^([a-f0-9]{40}|[a-f0-9]{64})$/.test(baseRevision) ||
		keys.some((k) => !validIcuKey(k)) ||
		over.some((k) => !Object.hasOwn(base, k))
	)
		throw Error('Invalid ICU catalog scope.');
	const messages: CompiledLocale['messages'] = {};
	for (const k of keys) {
		const source = parseIcuMessage(base[k]);
		if (Object.hasOwn(overrides, k)) {
			const translation = parseIcuMessage(overrides[k]);
			if (messageSignature(source) !== messageSignature(translation))
				throw Error('Translation placeholder contract mismatch.');
			messages[k] = { effectiveLocale: target, ast: translation };
		} else messages[k] = { effectiveLocale: fallback, ast: source };
	}
	const bundle: CompiledLocale = {
		version: 1,
		locale: target,
		direction: resolveTextDirection(target),
		baseLocale: fallback,
		baseRevision,
		messages,
	};
	const raw = Buffer.from(JSON.stringify(bundle), 'utf8');
	if (raw.length > 512 * 1024) throw Error('Compiled ICU bundle too large.');
	const compressed = gzipSync(raw, { level: 9 });
	if (compressed.length >= 15360) throw Error('Compressed locale chunk exceeds 15 KiB.');
	return {
		bundle,
		compressed,
		digest: createHash('sha256').update(compressed).digest('hex'),
		gzippedBytes: compressed.length,
		fallbackCount: keys.length - over.length,
	};
}
export function verifyIcuGzip(bytes: Buffer, expected: string) {
	if (bytes.length >= 15360 || createHash('sha256').update(bytes).digest('hex') !== expected)
		throw Error('Locale bundle integrity mismatch.');
	return validateCompiledLocale(
		JSON.parse(
			new TextDecoder('utf-8', { fatal: true }).decode(
				gunzipSync(bytes, { maxOutputLength: 512 * 1024 }),
			),
		),
	);
}
