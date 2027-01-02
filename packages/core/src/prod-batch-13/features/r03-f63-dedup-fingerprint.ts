import { createHmac } from 'node:crypto';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type DedupMode = 'exact_key' | 'semantic_hash';
export interface DedupFingerprintPolicy {
	mode: DedupMode;
	windowMinutes: number;
	volatilePaths: string[];
	keyId: string;
}
const id = (v: unknown, max = 128): v is string =>
	typeof v === 'string' && v.length <= max && /^[A-Za-z0-9_.:/-]+$/.test(v);
const dangerous = new Set(['__proto__', 'prototype', 'constructor']);
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
function keyAllowed(key: string) {
	return (
		key.length > 0 &&
		key.length <= 128 &&
		!dangerous.has(key) &&
		![...key].some((char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)
	);
}
function canonicalClone(value: unknown, depth = 0, budget = { nodes: 0 }): Json {
	if (depth > 32 || ++budget.nodes > 10000)
		throw new Error('Dedup payload complexity limit exceeded.');
	if (value === null || typeof value === 'boolean') return value;
	if (typeof value === 'string') {
		if (value.length > 32768) throw new Error('Dedup string length limit exceeded.');
		return value;
	}
	if (typeof value === 'number') {
		if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))
			throw new Error('Dedup number is not safely representable.');
		return value === 0 ? 0 : value;
	}
	if (Array.isArray(value)) {
		if (value.length > 1000) throw new Error('Dedup array length limit exceeded.');
		const result: Json[] = [];
		for (let i = 0; i < value.length; i++) {
			const desc = Object.getOwnPropertyDescriptor(value, i);
			if (!desc || !('value' in desc)) throw new Error('Sparse or accessor arrays not allowed.');
			result.push(canonicalClone(desc.value, depth + 1, budget));
		}
		return result;
	}
	if (
		value &&
		typeof value === 'object' &&
		(Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
	) {
		const input = value as Record<string, unknown>,
			result: Record<string, Json> = Object.create(null) as Record<string, Json>;
		for (const key of Object.keys(input).sort(cmp)) {
			if (!keyAllowed(key)) throw new Error('Unsafe dedup object key.');
			const desc = Object.getOwnPropertyDescriptor(input, key);
			if (!desc || !('value' in desc)) throw new Error('Accessor properties not allowed.');
			result[key] = canonicalClone(desc.value, depth + 1, budget);
		}
		return result;
	}
	throw new Error('Only bounded plain JSON payloads are supported.');
}
function pointer(path: string) {
	if (
		typeof path !== 'string' ||
		path.length < 2 ||
		path.length > 256 ||
		!path.startsWith('/') ||
		/~(?![01])/.test(path)
	)
		throw new Error('Invalid volatile JSON pointer.');
	const segments = path
		.slice(1)
		.split('/')
		.map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
	if (segments.length > 12 || segments.some((s) => !keyAllowed(s)))
		throw new Error('Unsafe volatile JSON pointer.');
	return {
		segments,
		canonical: '/' + segments.map((s) => s.replace(/~/g, '~0').replace(/\//g, '~1')).join('/'),
	};
}
export function validateDedupPolicy(policy: DedupFingerprintPolicy) {
	if (
		!policy ||
		!['exact_key', 'semantic_hash'].includes(policy.mode) ||
		!Number.isSafeInteger(policy.windowMinutes) ||
		policy.windowMinutes < 1 ||
		policy.windowMinutes > 43200 ||
		!id(policy.keyId) ||
		!Array.isArray(policy.volatilePaths) ||
		policy.volatilePaths.length > 32 ||
		(policy.mode === 'exact_key' && policy.volatilePaths.length !== 0)
	)
		throw new Error('Invalid dedup policy.');
	const paths = policy.volatilePaths.map(pointer).sort((a, b) => cmp(a.canonical, b.canonical));
	for (let i = 0; i < paths.length; i++) {
		if (i > 0 && paths[i].canonical === paths[i - 1].canonical)
			throw new Error('Duplicate volatile JSON pointer.');
		for (let j = 0; j < i; j++)
			if (paths[i].canonical.startsWith(paths[j].canonical + '/'))
				throw new Error('Overlapping volatile JSON pointers.');
	}
	return {
		mode: policy.mode,
		windowMinutes: policy.windowMinutes,
		volatilePaths: paths.map((p) => p.canonical),
		keyId: policy.keyId,
	};
}
function stripPointer(value: Json, segments: readonly string[]) {
	let cursor = value;
	for (let i = 0; i < segments.length; i++) {
		// Never remove array indices or silently collapse distinct array items.
		if (!cursor || typeof cursor !== 'object' || Array.isArray(cursor))
			throw new Error('Volatile pointer must traverse only object fields.');
		const field = segments[i];
		if (!Object.hasOwn(cursor, field)) return;
		if (i === segments.length - 1) {
			delete cursor[field];
			return;
		}
		cursor = cursor[field];
	}
}
function hasSubstance(value: Json): boolean {
	if (value === null || typeof value !== 'object') return true;
	if (Array.isArray(value)) return value.some(hasSubstance);
	return Object.values(value).some(hasSubstance);
}
const hmac = (key: Buffer, domain: string, tenantId: string, triggerId: string, value: string) =>
	createHmac('sha256', key)
		.update(JSON.stringify(['nrj8n-f63-v1', domain, tenantId, triggerId, value]))
		.digest('hex');
export function dedupFingerprint(
	policy: DedupFingerprintPolicy,
	scope: { tenantId: string; triggerId: string },
	key: Buffer,
	payload: unknown,
	exactKey?: string,
) {
	const valid = validateDedupPolicy(policy);
	if (!id(scope.tenantId) || !id(scope.triggerId) || !Buffer.isBuffer(key) || key.length !== 32)
		throw new Error('Invalid dedup scope or persistent key.');
	const clone = canonicalClone(payload),
		raw = JSON.stringify(clone);
	if (Buffer.byteLength(raw, 'utf8') > 262144)
		throw new Error('Dedup payload byte limit exceeded.');
	const payloadDigest = hmac(key, 'full', scope.tenantId, scope.triggerId, raw);
	if (valid.mode === 'exact_key') {
		if (!id(exactKey, 255)) throw new Error('Verified exact idempotency key required.');
		return {
			fingerprint: hmac(key, 'exact', scope.tenantId, scope.triggerId, exactKey),
			payloadDigest,
		};
	}
	if (!clone || typeof clone !== 'object' || Array.isArray(clone))
		throw new Error('Semantic dedup requires an object payload.');
	for (const path of valid.volatilePaths) stripPointer(clone, pointer(path).segments);
	if (!hasSubstance(clone))
		throw new Error('Volatile policy removes all meaningful payload fields.');
	return {
		fingerprint: hmac(key, 'semantic', scope.tenantId, scope.triggerId, JSON.stringify(clone)),
		payloadDigest,
	};
}
export function hitRateBasisPoints(duplicateCount: string, deliveryCount: string) {
	if (!/^(0|[1-9]\d{0,18})$/.test(duplicateCount) || !/^(0|[1-9]\d{0,18})$/.test(deliveryCount))
		throw new Error('Invalid dedup metric counter.');
	const duplicates = BigInt(duplicateCount),
		total = BigInt(deliveryCount);
	if (duplicates > total) throw new Error('Dedup metric invariant violated.');
	return total === 0n ? 0 : Number((duplicates * 10000n) / total);
}
