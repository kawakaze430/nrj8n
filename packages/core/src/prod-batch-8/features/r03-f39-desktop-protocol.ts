import { createHash } from 'node:crypto';

export const DESKTOP_SYNC_PROTOCOL = 1;
export const DESKTOP_DELTA_LIMIT = 50;
export const DESKTOP_DELTA_BYTES = 900_000;
export const DESKTOP_DOCUMENT_BYTES = 256 * 1024;

export type DesktopJson =
	| null
	| boolean
	| number
	| string
	| DesktopJson[]
	| { [key: string]: DesktopJson };
export interface DesktopCiphertext {
	alg: 'AES-256-GCM';
	iv: string;
	tag: string;
	ciphertext: string;
}
export interface DesktopDeltaBody {
	deviceId: string;
	seq: number;
	opId: string;
	documentId: string;
	baseRevision: number;
	kind: 'put' | 'delete';
	body: DesktopCiphertext | null;
}
export type DesktopDelta = DesktopDeltaBody & { digest: string };
export interface DesktopReceipt {
	deviceId: string;
	seq: number;
	opId: string;
	documentId: string;
	digest: string;
	status: 'accepted' | 'conflict';
	serverRevision: number;
}

export function canonicalDesktopJson(value: unknown): string {
	if (value === null || typeof value === 'boolean' || typeof value === 'string')
		return JSON.stringify(value);
	if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
	if (Array.isArray(value)) {
		const items: string[] = [];
		for (let i = 0; i < value.length; i += 1) {
			if (!Object.hasOwn(value, i))
				throw new TypeError('Sparse arrays are not valid desktop data.');
			items.push(canonicalDesktopJson(value[i]));
		}
		return `[${items.join(',')}]`;
	}
	if (
		value &&
		typeof value === 'object' &&
		(Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
	) {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${canonicalDesktopJson(record[key])}`)
			.join(',')}}`;
	}
	throw new TypeError('Desktop data must be finite JSON.');
}
export function validDesktopId(value: unknown): value is string {
	return (
		typeof value === 'string' &&
		/^[A-Za-z0-9_.:-]{1,128}$/.test(value) &&
		!['__proto__', 'constructor', 'prototype'].includes(value)
	);
}
function exactObject(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
	return (
		!!value &&
		typeof value === 'object' &&
		!Array.isArray(value) &&
		(Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
		Object.keys(value).length === keys.length &&
		keys.every((key) => Object.hasOwn(value, key))
	);
}
function safeInt(value: unknown, min: number): value is number {
	return (
		typeof value === 'number' &&
		Number.isSafeInteger(value) &&
		value >= min &&
		value < Number.MAX_SAFE_INTEGER
	);
}
function validBase64(value: unknown, bytes: number, exact = false): value is string {
	if (
		typeof value !== 'string' ||
		value.length > Math.ceil(bytes / 3) * 4 ||
		!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
	)
		return false;
	const decoded = Buffer.from(value, 'base64');
	return (
		decoded.toString('base64') === value &&
		(exact ? decoded.length === bytes : decoded.length > 0 && decoded.length <= bytes)
	);
}
function validCiphertext(value: unknown): value is DesktopCiphertext {
	return (
		exactObject(value, ['alg', 'iv', 'tag', 'ciphertext']) &&
		value.alg === 'AES-256-GCM' &&
		validBase64(value.iv, 12, true) &&
		validBase64(value.tag, 16, true) &&
		validBase64(value.ciphertext, DESKTOP_DOCUMENT_BYTES)
	);
}
function digestHex(value: string) {
	return createHash('sha256').update(value, 'utf8').digest('hex');
}
export function desktopDeltaDigest(body: DesktopDeltaBody) {
	return digestHex(canonicalDesktopJson(body));
}
export function parseDesktopDelta(raw: unknown): DesktopDelta {
	if (
		!exactObject(raw, [
			'deviceId',
			'seq',
			'opId',
			'documentId',
			'baseRevision',
			'kind',
			'body',
			'digest',
		]) ||
		!validDesktopId(raw.deviceId) ||
		!safeInt(raw.seq, 1) ||
		!validDesktopId(raw.opId) ||
		!validDesktopId(raw.documentId) ||
		!safeInt(raw.baseRevision, 0) ||
		(raw.kind !== 'put' && raw.kind !== 'delete') ||
		(raw.kind === 'put' ? !validCiphertext(raw.body) : raw.body !== null) ||
		typeof raw.digest !== 'string' ||
		!/^[a-f0-9]{64}$/.test(raw.digest)
	) {
		throw new TypeError('Invalid desktop delta schema.');
	}
	const body: DesktopDeltaBody = {
		deviceId: raw.deviceId,
		seq: raw.seq,
		opId: raw.opId,
		documentId: raw.documentId,
		baseRevision: raw.baseRevision,
		kind: raw.kind,
		body: raw.body as DesktopCiphertext | null,
	};
	if (desktopDeltaDigest(body) !== raw.digest) throw new Error('Desktop delta digest mismatch.');
	return { ...body, digest: raw.digest };
}

/** Strict contiguous batches, including exact old receipts on connection retry. */
export function parseDesktopBatch(deviceId: string, values: unknown): DesktopDelta[] {
	if (
		!validDesktopId(deviceId) ||
		!Array.isArray(values) ||
		values.length < 1 ||
		values.length > DESKTOP_DELTA_LIMIT
	)
		throw new TypeError('Invalid desktop batch size.');
	const rows = values.map(parseDesktopDelta);
	let previous = rows[0]?.seq ?? 0;
	const ops = new Set<string>();
	for (const [index, row] of rows.entries()) {
		if (row.deviceId !== deviceId || (index > 0 && row.seq !== previous + 1) || ops.has(row.opId))
			throw new Error('Desktop batch sequence or identity mismatch.');
		previous = row.seq;
		ops.add(row.opId);
	}
	if (Buffer.byteLength(canonicalDesktopJson(rows), 'utf8') > DESKTOP_DELTA_BYTES)
		throw new RangeError('Desktop batch too large.');
	return rows;
}

export function parseDesktopReceipt(raw: unknown, expected: DesktopDelta): DesktopReceipt {
	if (
		!exactObject(raw, [
			'deviceId',
			'seq',
			'opId',
			'documentId',
			'digest',
			'status',
			'serverRevision',
		]) ||
		raw.deviceId !== expected.deviceId ||
		raw.seq !== expected.seq ||
		raw.opId !== expected.opId ||
		raw.documentId !== expected.documentId ||
		raw.digest !== expected.digest ||
		(raw.status !== 'accepted' && raw.status !== 'conflict') ||
		!safeInt(raw.serverRevision, 0) ||
		(raw.status === 'accepted' && raw.serverRevision !== expected.baseRevision + 1) ||
		(raw.status === 'conflict' && raw.serverRevision === expected.baseRevision)
	) {
		throw new Error('Desktop receipt does not match the submitted operation.');
	}
	return {
		deviceId: expected.deviceId,
		seq: expected.seq,
		opId: expected.opId,
		documentId: expected.documentId,
		digest: expected.digest,
		status: raw.status,
		serverRevision: raw.serverRevision,
	};
}
