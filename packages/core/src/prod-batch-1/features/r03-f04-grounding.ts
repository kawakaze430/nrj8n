/** Source offsets are UTF-16 indices into the actual submitted prompt. */
export interface AgentSourceSpan {
	readonly key: string;
	readonly start: number;
	readonly end: number;
}

export interface GroundedExtraction {
	readonly fields: Record<string, string>;
	readonly spans: readonly AgentSourceSpan[];
	/** Exact requested-field evidence coverage, NOT empirically calibrated confidence. */
	readonly confidence: number;
	readonly providerConfidence?: number;
}

export function validExtractionKey(key: string): boolean {
	return (
		/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(key) &&
		!['__proto__', 'constructor', 'prototype'].includes(key)
	);
}

export function validateExtractionScope(prompt: string, keys: readonly string[]) {
	if (
		typeof prompt !== 'string' ||
		prompt.length < 1 ||
		prompt.length > 16_000 ||
		!Array.isArray(keys) ||
		keys.length > 50 ||
		keys.some((key) => typeof key !== 'string' || !validExtractionKey(key)) ||
		new Set(keys).size !== keys.length
	)
		throw new RangeError('Invalid structured extraction scope.');
}

function evidenceConfidence(count: number, keys: readonly string[]) {
	return keys.length === 0 ? 0 : count / keys.length;
}

/** Fail closed instead of exposing hallucinated, unexpected or ungrounded data. */
export function validateGroundedInference(
	prompt: string,
	keys: readonly string[],
	raw: unknown,
): GroundedExtraction {
	validateExtractionScope(prompt, keys);
	if (!raw || typeof raw !== 'object' || Array.isArray(raw))
		throw new Error('Invalid inference result.');
	const result = raw as Record<string, unknown>;
	if (
		Object.keys(result).some((key) => key !== 'fields' && key !== 'confidence') ||
		!result.fields ||
		typeof result.fields !== 'object' ||
		Array.isArray(result.fields) ||
		(Object.getPrototypeOf(result.fields) !== Object.prototype &&
			Object.getPrototypeOf(result.fields) !== null) ||
		typeof result.confidence !== 'number' ||
		!Number.isFinite(result.confidence) ||
		result.confidence < 0 ||
		result.confidence > 1
	)
		throw new Error('Invalid inference schema.');
	const fields: Record<string, string> = {};
	const spans: AgentSourceSpan[] = [];
	for (const [key, value] of Object.entries(result.fields)) {
		if (!keys.includes(key) || typeof value !== 'string' || !value.trim() || value.length > 4096) {
			throw new Error('Unexpected or invalid extracted field.');
		}
		const start = prompt.indexOf(value);
		if (start < 0) throw new Error('Inference field has no exact source span.');
		fields[key] = value;
		spans.push({ key, start, end: start + value.length });
	}
	if (Buffer.byteLength(JSON.stringify(fields), 'utf8') > 64 * 1024)
		throw new Error('Grounded extraction exceeds 64 KiB.');
	return {
		fields,
		spans,
		confidence: evidenceConfidence(spans.length, keys),
		providerConfidence: result.confidence,
	};
}

/** Locate literal validated ASCII keys without constructing a dynamic regular expression.
 * ASCII folding preserves UTF-16 source offsets even for non-ASCII prompt text. */
function literalFieldMatch(prompt: string, folded: string, key: string) {
	const needle = key.toLowerCase();
	const suffix = /["']?[ \t]*[:=][ \t]*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|((?!["'])[^\r\n,;}\]]+))/y;
	let offset = 0;
	while (offset < prompt.length) {
		const index = folded.indexOf(needle, offset);
		if (index < 0) return null;
		offset = index + 1;
		const start = index > 0 && /["']/.test(prompt[index - 1]) ? index - 1 : index;
		if (start !== 0 && !/[\s,{;(\[]/.test(prompt[start - 1])) continue;
		suffix.lastIndex = index + key.length;
		const match = suffix.exec(prompt);
		if (match) return match;
	}
	return null;
}

/** Bounded deterministic fallback. No score is invented for missing evidence. */
export function heuristicStructuredExtract(
	prompt: string,
	keys: readonly string[],
): GroundedExtraction {
	validateExtractionScope(prompt, keys);
	const fields: Record<string, string> = {};
	const spans: AgentSourceSpan[] = [];
	const folded = prompt.replace(/[A-Z]/g, (value) => value.toLowerCase());
	for (const key of keys) {
		const match = literalFieldMatch(prompt, folded, key);
		if (!match) continue;
		const quoted = match[1] ?? match[2];
		const unquoted = match[3];
		const value = quoted ?? unquoted?.trim() ?? '';
		if (!value.trim() || value.length > 4096 || (quoted === undefined && /^["']/.test(value)))
			continue;
		// Use the last captured token in the match: earlier text may contain the same key.
		const endOfValue = match.index + match[0].length - (quoted === undefined ? 0 : 1);
		const rawValue = quoted ?? unquoted ?? '';
		const leading = quoted === undefined ? rawValue.indexOf(value) : 0;
		const start = endOfValue - rawValue.length + leading;
		if (leading < 0 || prompt.slice(start, start + value.length) !== value) continue;
		if (Buffer.byteLength(JSON.stringify({ ...fields, [key]: value }), 'utf8') > 64 * 1024)
			continue;
		fields[key] = value;
		spans.push({ key, start, end: start + value.length });
	}
	return { fields, spans, confidence: evidenceConfidence(spans.length, keys) };
}
