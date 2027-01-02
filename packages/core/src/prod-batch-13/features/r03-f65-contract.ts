import { createHash } from 'node:crypto';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Kind = 'null' | 'boolean' | 'number' | 'integer' | 'string' | 'array' | 'object';
export type DriftContract = {
	type: Kind;
	properties?: Record<string, DriftContract>;
	required?: string[];
	additionalProperties?: boolean;
	items?: DriftContract;
};
export type DriftViolation = { path: string; reason: 'missing' | 'type' | 'unexpected' };
export type DriftRename = { fromObserved: string; toExpected: string };
const kinds = new Set<Kind>(['null', 'boolean', 'number', 'integer', 'string', 'array', 'object']);
const unsafe = new Set(['__proto__', 'prototype', 'constructor']);
function record(v: unknown): v is Record<string, unknown> {
	return (
		!!v &&
		typeof v === 'object' &&
		!Array.isArray(v) &&
		(Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null)
	);
}
function field(k: string) {
	return (
		k.length > 0 &&
		k.length <= 128 &&
		!unsafe.has(k) &&
		![...k].some((char) => char.charCodeAt(0) < 32)
	);
}
function bound(v: unknown, depth = 0, count = { value: 0, bytes: 0 }): asserts v is Json {
	if (depth > 24 || ++count.value > 20000)
		throw new RangeError('Drift input exceeds structural limits.');
	if (v === null || typeof v === 'boolean') return;
	if (typeof v === 'number' && Number.isFinite(v)) return;
	if (typeof v === 'string' && v.length <= 65536) {
		count.bytes += Buffer.byteLength(v);
		if (count.bytes > 1048576) throw new RangeError('Payload exceeds 1 MiB.');
		return;
	}
	if (Array.isArray(v)) {
		for (let i = 0; i < v.length; i++) {
			if (!Object.hasOwn(v, i)) throw new TypeError('Sparse payload.');
			bound(v[i], depth + 1, count);
		}
		return;
	}
	if (!record(v)) throw new TypeError('Invalid JSON payload.');
	for (const [key, value] of Object.entries(v)) {
		if (!field(key)) throw new TypeError('Invalid field.');
		count.bytes += Buffer.byteLength(key);
		if (count.bytes > 1048576) throw new RangeError('Payload exceeds 1 MiB.');
		bound(value, depth + 1, count);
	}
}
function canonical(v: Json): string {
	if (v === null || typeof v !== 'object') return JSON.stringify(v);
	if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
	return (
		'{' +
		Object.keys(v)
			.sort()
			.map((k) => JSON.stringify(k) + ':' + canonical(v[k]))
			.join(',') +
		'}'
	);
}
export function driftHash(value: unknown): string {
	bound(value);
	const bytes = canonical(value);
	if (Buffer.byteLength(bytes) > 1048576) throw new RangeError('Drift evidence exceeds 1 MiB.');
	return createHash('sha256').update(bytes).digest('hex');
}
function validateObject(s: Record<string, unknown>, depth: number, count: { value: number }) {
	if (
		!record(s.properties) ||
		!Array.isArray(s.required) ||
		typeof s.additionalProperties !== 'boolean'
	)
		throw new TypeError(
			'Object schema must declare properties, required, and additionalProperties.',
		);
	const required = s.required;
	if (
		required.some((k) => typeof k !== 'string' || !Object.hasOwn(s.properties as object, k)) ||
		new Set(required).size !== required.length
	)
		throw new TypeError('Invalid required fields.');
	for (const [k, v] of Object.entries(s.properties)) {
		if (!field(k)) throw new TypeError('Invalid contract field.');
		validateContract(v, depth + 1, count);
	}
}
function validateContract(s: unknown, depth = 0, count = { value: 0 }): asserts s is DriftContract {
	if (depth > 16 || ++count.value > 512 || !record(s) || !kinds.has(s.type as Kind))
		throw new TypeError('Unsupported schema contract.');
	const allowed =
		s.type === 'object'
			? ['type', 'properties', 'required', 'additionalProperties']
			: s.type === 'array'
				? ['type', 'items']
				: ['type'];
	if (Object.keys(s).some((k) => !allowed.includes(k)))
		throw new TypeError('Unsupported schema keyword.');
	if (s.type === 'object') validateObject(s, depth, count);
	if (s.type === 'array') validateContract(s.items, depth + 1, count);
}
function kindMatches(type: Kind, v: unknown): boolean {
	switch (type) {
		case 'null':
			return v === null;
		case 'array':
			return Array.isArray(v);
		case 'object':
			return record(v);
		case 'integer':
			return typeof v === 'number' && Number.isSafeInteger(v);
		default:
			return typeof v === type;
	}
}
function pointer(k: string) {
	return k.replaceAll('~', '~0').replaceAll('/', '~1');
}
function inspect(s: DriftContract, v: Json, path: string, violations: DriftViolation[]) {
	if (violations.length >= 20000) throw new RangeError('Too many schema violations.');
	if (!kindMatches(s.type, v)) {
		violations.push({ path, reason: 'type' });
		return;
	}
	if (s.type === 'array' && Array.isArray(v) && s.items) {
		for (let i = 0; i < v.length; i++) inspect(s.items, v[i], path + '/' + i, violations);
	}
	if (s.type === 'object' && record(v) && s.properties) {
		const obj = v as Record<string, Json>;
		for (const k of s.required ?? []) {
			if (!Object.hasOwn(obj, k))
				violations.push({ path: path + '/' + pointer(k), reason: 'missing' });
		}
		for (const [k, value] of Object.entries(obj)) {
			const p = path + '/' + pointer(k);
			if (Object.hasOwn(s.properties, k)) inspect(s.properties[k], value, p, violations);
			else if (!s.additionalProperties) violations.push({ path: p, reason: 'unexpected' });
		}
	}
}
export function detectSchemaDrift(contract: unknown, payload: unknown) {
	validateContract(contract);
	bound(payload);
	if (Buffer.byteLength(canonical(payload)) > 1048576)
		throw new RangeError('Payload exceeds 1 MiB.');
	const violations: DriftViolation[] = [];
	inspect(contract, payload, '', violations);
	return violations.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}
/** R38 is only a proposal source. A rename must never overwrite a field,
 * fabricate values, change types, or remove other information. This first
 * conservative compiler accepts top-level renames only and revalidates every
 * nested value against the pinned contract. */
export function verifyDriftRenames(
	contract: unknown,
	payload: unknown,
	proposal: unknown,
): DriftRename[] {
	validateContract(contract);
	bound(payload);
	if (
		contract.type !== 'object' ||
		!record(payload) ||
		!Array.isArray(proposal) ||
		proposal.length === 0 ||
		proposal.length > 100
	)
		throw new TypeError('Unsupported mapping proposal.');
	const clone: Record<string, Json> = Object.assign(
		Object.create(null) as Record<string, Json>,
		payload,
	);
	const mappings: DriftRename[] = [];
	const sources = new Set<string>(),
		targets = new Set<string>();
	for (const entry of proposal) {
		if (
			!record(entry) ||
			Object.keys(entry).length !== 2 ||
			typeof entry.fromObserved !== 'string' ||
			typeof entry.toExpected !== 'string'
		)
			throw new TypeError('Invalid mapping.');
		const from = entry.fromObserved,
			to = entry.toExpected;
		if (
			!field(from) ||
			!field(to) ||
			sources.has(from) ||
			targets.has(to) ||
			!Object.hasOwn(payload, from) ||
			Object.hasOwn(payload, to)
		)
			throw new TypeError('Unsafe mapping.');
		if (
			Object.hasOwn(contract.properties ?? {}, from) ||
			!Object.hasOwn(contract.properties ?? {}, to)
		)
			throw new TypeError('Mapping must rename an unexpected field to a missing contract field.');
		sources.add(from);
		targets.add(to);
		mappings.push({ fromObserved: from, toExpected: to });
		clone[to] = (payload as Record<string, Json>)[from];
		delete clone[from];
	}
	if (detectSchemaDrift(contract, clone).length !== 0)
		throw new TypeError('Mapping does not satisfy the pinned contract.');
	return mappings.sort((a, b) =>
		a.toExpected < b.toExpected ? -1 : a.toExpected > b.toExpected ? 1 : 0,
	);
}
