import { createHash } from 'node:crypto';
export type StreamFormat = 'csv' | 'jsonl';
type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type StreamRow = string[] | Json;
export const MAX_STREAM_CHUNK_BYTES = 262144;
export const MAX_STREAM_RECORD_CHARS = 65536;
export const MAX_STREAM_BATCH_ROWS = 256;
export const MAX_STREAM_BATCH_BYTES = 524288;
function checkRecord(s: string) {
	if (s.length > MAX_STREAM_RECORD_CHARS || Buffer.byteLength(s) > MAX_STREAM_RECORD_CHARS)
		throw new RangeError('Record exceeds streaming limit.');
}
function parseCsvRecord(record: string): string[] {
	checkRecord(record);
	if (!record.includes('"')) {
		if (record.includes('\r')) throw new TypeError('Unexpected CR in CSV field.');
		const fields = record.split(',');
		if (fields.length > 256) throw new RangeError('Too many CSV columns.');
		return fields;
	}
	const fields: string[] = [];
	let field = '',
		quoted = false,
		closed = false;
	for (let i = 0; i < record.length; i++) {
		const c = record[i];
		if (quoted) {
			if (c === '"') {
				if (record[i + 1] === '"') {
					field += '"';
					i++;
				} else {
					quoted = false;
					closed = true;
				}
			} else field += c;
		} else if (c === ',') {
			fields.push(field);
			field = '';
			closed = false;
		} else if (c === '"') {
			if (field.length || closed) throw new TypeError('Misplaced CSV quote.');
			quoted = true;
		} else {
			if (closed || c === '\r' || c === '\n') throw new TypeError('Malformed CSV field.');
			field += c;
		}
		if (fields.length > 255) throw new RangeError('Too many CSV columns.');
	}
	if (quoted) throw new TypeError('Unclosed CSV quote.');
	fields.push(field);
	return fields;
}
function quoteParity(segment: string, old: boolean) {
	let quoted = old,
		i = segment.indexOf('"');
	while (i >= 0) {
		quoted = !quoted;
		i = segment.indexOf('"', i + 1);
	}
	return quoted;
}
/** Actual streaming RFC-style comma/quote parsing with LF/CRLF delimiters,
 * strict UTF-8, multiline quoted fields and hard record/chunk bounds. */
export async function* iterateCsv(
	source: AsyncIterable<Uint8Array>,
	signal?: AbortSignal,
): AsyncGenerator<string[]> {
	const decoder = new TextDecoder('utf-8', { fatal: true });
	let carry = '',
		quoted = false;
	for await (const chunk of source) {
		signal?.throwIfAborted();
		if (!(chunk instanceof Uint8Array) || chunk.byteLength > MAX_STREAM_CHUNK_BYTES)
			throw new RangeError('Oversized or invalid source chunk.');
		const text = decoder.decode(chunk, { stream: true });
		let start = 0;
		while (start < text.length) {
			const lf = text.indexOf('\n', start),
				end = lf < 0 ? text.length : lf,
				segment = text.slice(start, end);
			quoted = quoteParity(segment, quoted);
			carry += segment;
			if (carry.length > MAX_STREAM_RECORD_CHARS)
				throw new RangeError('Record exceeds streaming limit.');
			if (lf < 0) {
				start = text.length;
				continue;
			}
			if (quoted) {
				carry += '\n';
			} else {
				const record = carry.endsWith('\r') ? carry.slice(0, -1) : carry;
				yield parseCsvRecord(record);
				carry = '';
			}
			start = lf + 1;
		}
	}
	const rest = decoder.decode();
	carry += rest;
	quoted = quoteParity(rest, quoted);
	if (quoted) throw new TypeError('Unclosed CSV quote.');
	if (carry.length) yield parseCsvRecord(carry);
}
function validateJsonRow(v: unknown, depth = 0, budget = { nodes: 0 }): asserts v is Json {
	if (depth > 24 || ++budget.nodes > 10000) throw new RangeError('JSONL row complexity exceeded.');
	if (v === null || typeof v === 'string' || typeof v === 'boolean') return;
	if (
		typeof v === 'number' &&
		Number.isFinite(v) &&
		(!Number.isInteger(v) || Number.isSafeInteger(v))
	)
		return;
	if (Array.isArray(v)) {
		for (const child of v) validateJsonRow(child, depth + 1, budget);
		return;
	}
	if (!v || typeof v !== 'object' || Object.getPrototypeOf(v) !== Object.prototype)
		throw new TypeError('Invalid JSONL value.');
	for (const [k, child] of Object.entries(v)) {
		if (['__proto__', 'prototype', 'constructor'].includes(k))
			throw new TypeError('Unsafe JSONL object key.');
		validateJsonRow(child, depth + 1, budget);
	}
}
function parseJsonlRecord(record: string): Json {
	checkRecord(record);
	const value: unknown = JSON.parse(record);
	validateJsonRow(value);
	return value;
}
export async function* iterateJsonl(
	source: AsyncIterable<Uint8Array>,
	signal?: AbortSignal,
): AsyncGenerator<Json> {
	const decoder = new TextDecoder('utf-8', { fatal: true });
	let carry = '';
	for await (const chunk of source) {
		signal?.throwIfAborted();
		if (!(chunk instanceof Uint8Array) || chunk.byteLength > MAX_STREAM_CHUNK_BYTES)
			throw new RangeError('Oversized or invalid source chunk.');
		const text = decoder.decode(chunk, { stream: true });
		let start = 0;
		while (start < text.length) {
			const lf = text.indexOf('\n', start),
				end = lf < 0 ? text.length : lf;
			carry += text.slice(start, end);
			if (carry.length > MAX_STREAM_RECORD_CHARS)
				throw new RangeError('JSONL record exceeds limit.');
			if (lf < 0) {
				start = text.length;
				continue;
			}
			const record = carry.endsWith('\r') ? carry.slice(0, -1) : carry;
			if (record.trim()) yield parseJsonlRecord(record);
			carry = '';
			start = lf + 1;
		}
	}
	carry += decoder.decode();
	if (carry.trim()) yield parseJsonlRecord(carry);
}
export type StreamMetrics = {
	bytes: number;
	rows: number;
	batches: number;
	sourceDigest: string;
	peakProcessRssBytes: number;
};
export type StreamBatch = { index: number; rows: StreamRow[]; digest: string };
const digest = (s: string) => createHash('sha256').update(s).digest('hex');
export async function streamBatches(
	source: AsyncIterable<Uint8Array>,
	format: StreamFormat,
	expectedBytes: number,
	expectedDigest: string,
	maxRows: number,
	write: (batch: StreamBatch) => Promise<void>,
	signal?: AbortSignal,
): Promise<StreamMetrics> {
	if (
		!['csv', 'jsonl'].includes(format) ||
		!Number.isSafeInteger(expectedBytes) ||
		expectedBytes < 0 ||
		!/^([a-f0-9]{64})$/.test(expectedDigest) ||
		!Number.isSafeInteger(maxRows) ||
		maxRows < 1 ||
		maxRows > MAX_STREAM_BATCH_ROWS
	)
		throw new TypeError('Invalid stream contract.');
	const h = createHash('sha256');
	let bytes = 0,
		rows = 0,
		batches = 0,
		peak = process.memoryUsage().rss;
	const hashed = (async function* () {
		for await (const chunk of source) {
			signal?.throwIfAborted();
			if (!(chunk instanceof Uint8Array) || chunk.byteLength > MAX_STREAM_CHUNK_BYTES)
				throw new RangeError('Oversized source chunk.');
			bytes += chunk.byteLength;
			if (bytes > expectedBytes) throw new Error('Source exceeds pinned size.');
			h.update(chunk);
			yield chunk;
		}
	})();
	const iterable = format === 'csv' ? iterateCsv(hashed, signal) : iterateJsonl(hashed, signal);
	let pending: StreamRow[] = [],
		pendingBytes = 0;
	const flush = async () => {
		if (!pending.length) return;
		signal?.throwIfAborted();
		const payload = pending;
		pending = [];
		pendingBytes = 0;
		await write({ index: batches, rows: payload, digest: digest(JSON.stringify(payload)) });
		batches++;
		peak = Math.max(peak, process.memoryUsage().rss);
	};
	for await (const row of iterable) {
		signal?.throwIfAborted();
		const size = Buffer.byteLength(JSON.stringify(row)) + 1;
		if (size > MAX_STREAM_BATCH_BYTES) throw new RangeError('Row exceeds batch memory bound.');
		if (pending.length >= maxRows || pendingBytes + size > MAX_STREAM_BATCH_BYTES) await flush();
		pending.push(row);
		pendingBytes += size;
		rows++;
	}
	await flush();
	const sourceDigest = h.digest('hex');
	if (bytes !== expectedBytes || sourceDigest !== expectedDigest)
		throw new Error('Pinned source length or content digest mismatch.');
	return {
		bytes,
		rows,
		batches,
		sourceDigest,
		peakProcessRssBytes: Math.max(peak, process.memoryUsage().rss),
	};
}
