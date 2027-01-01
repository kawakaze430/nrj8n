import {
	createCipheriv,
	createDecipheriv,
	createHash,
	randomBytes,
	verify,
	type KeyObject,
} from 'node:crypto';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type FixtureShape =
	| { type: 'object'; properties: Record<string, FixtureShape> }
	| { type: 'array'; items: FixtureShape }
	| { type: 'string' | 'number' | 'integer' | 'boolean' | 'null' | 'date' };
export type FuzzCategory = 'nulls' | 'unicode_overflow' | 'array_10x' | 'malformed_dates';
export type FuzzCase = {
	id: string;
	category: FuzzCategory;
	path: string[];
	payload: Json;
	digest: string;
};
const cats: FuzzCategory[] = ['nulls', 'unicode_overflow', 'array_10x', 'malformed_dates'];
const forbidden = new Set(['__proto__', 'prototype', 'constructor']);
const object = (v: unknown): v is Record<string, unknown> =>
	!!v &&
	typeof v === 'object' &&
	!Array.isArray(v) &&
	(Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
const safeKey = (k: string) => /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(k) && !forbidden.has(k);
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const hex = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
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
export const syntheticDigest = (v: Json) => createHash('sha256').update(canonical(v)).digest('hex');
function validateShape(s: unknown, depth = 0, budget = { nodes: 0 }): asserts s is FixtureShape {
	if (depth > 12 || ++budget.nodes > 256 || !object(s) || typeof s.type !== 'string')
		throw new TypeError('Invalid approved fixture shape.');
	const allowed =
		s.type === 'object'
			? ['type', 'properties']
			: s.type === 'array'
				? ['type', 'items']
				: ['type'];
	if (Object.keys(s).some((k) => !allowed.includes(k)))
		throw new TypeError('Unsupported fixture shape keyword.');
	if (s.type === 'object') {
		if (!object(s.properties)) throw new TypeError('Missing fixture properties.');
		for (const [key, value] of Object.entries(s.properties)) {
			if (!safeKey(key)) throw new TypeError('Unsafe approved property.');
			validateShape(value, depth + 1, budget);
		}
	} else if (s.type === 'array') validateShape(s.items, depth + 1, budget);
	else if (!['string', 'number', 'integer', 'boolean', 'null', 'date'].includes(s.type))
		throw new TypeError('Unsupported fixture type.');
}
/** Rebuild values from trusted schema, NEVER retain a captured scalar, a
 * dynamic object key, headers, URLs, credentials or free-form text. F56
 * masking remains mandatory at the provider boundary as defense in depth. */
function synthetic(
	s: FixtureShape,
	v: unknown,
	depth = 0,
	budget = { nodes: 0, removed: 0 },
): Json {
	if (depth > 12 || ++budget.nodes > 5000)
		throw new TypeError('Fixture projection exceeds limits.');
	if (v === null) return null;
	switch (s.type) {
		case 'object': {
			const result: Record<string, Json> = Object.create(null) as Record<string, Json>;
			for (const key of Object.keys(s.properties).sort()) {
				const d = object(v) ? Object.getOwnPropertyDescriptor(v, key) : undefined;
				if (d && 'value' in d)
					result[key] = synthetic(s.properties[key], d.value, depth + 1, budget);
			}
			return result;
		}
		case 'array': {
			const result: Json[] = [];
			if (Array.isArray(v))
				for (let i = 0; i < Math.min(v.length, 10); i++) {
					const d = Object.getOwnPropertyDescriptor(v, i);
					if (d && 'value' in d) result.push(synthetic(s.items, d.value, depth + 1, budget));
				}
			return result;
		}
		case 'string':
			budget.removed++;
			return 'synthetic';
		case 'date':
			budget.removed++;
			return '2000-01-01T00:00:00.000Z';
		case 'integer':
		case 'number':
			budget.removed++;
			return 1;
		case 'boolean':
			budget.removed++;
			return true;
		case 'null':
			return null;
	}
}
export function projectSyntheticFixture(shape: unknown, sanitizedPayload: unknown) {
	validateShape(shape);
	const budget = { nodes: 0, removed: 0 },
		fixture = synthetic(shape, sanitizedPayload, 0, budget);
	if (Buffer.byteLength(canonical(fixture)) > 262144)
		throw new TypeError('Synthetic fixture too large.');
	return { fixture, syntheticScalarCount: budget.removed, digest: syntheticDigest(fixture) };
}
function collect(v: Json, path: string[], paths: string[][]) {
	paths.push(path);
	if (paths.length > 5000) throw new TypeError('Too many fixture nodes.');
	if (Array.isArray(v)) {
		for (let i = 0; i < v.length; i++) collect(v[i], [...path, String(i)], paths);
	} else if (v !== null && typeof v === 'object')
		for (const k of Object.keys(v).sort()) collect(v[k], [...path, k], paths);
}
function at(v: Json, path: string[]): Json {
	let cursor = v;
	for (const k of path)
		cursor = Array.isArray(cursor) ? cursor[Number(k)] : (cursor as Record<string, Json>)[k];
	return cursor;
}
function replace(v: Json, path: string[], replacement: Json): Json {
	if (!path.length) return replacement;
	const [key, ...rest] = path;
	if (Array.isArray(v))
		return v.map((item, i) => (String(i) === key ? replace(item, rest, replacement) : item));
	const obj = v as Record<string, Json>;
	return { ...obj, [key]: replace(obj[key], rest, replacement) };
}
function mutation(category: FuzzCategory, value: Json, i: number): Json {
	switch (category) {
		case 'nulls':
			return null;
		case 'unicode_overflow':
			return '🧪𐐷é\u200d'.repeat(1 + (i % 128)) + '-' + i;
		case 'malformed_dates':
			return '2000-13-' + String(i + 32).padStart(2, '0') + 'T25:99:99Z';
		case 'array_10x': {
			const original = Array.isArray(value) ? value : [value],
				length = Math.min(100, Math.max(10, original.length * 10));
			return Array.from({ length }, (_, j) =>
				original.length ? original[(i + j) % original.length] : null,
			);
		}
	}
}
function assertSyntheticBase(v: Json, depth = 0, count = { n: 0 }) {
	if (depth > 12 || ++count.n > 5000) throw new TypeError('Synthetic fixture complexity limit.');
	if (v === null || v === true || v === 1 || v === 'synthetic' || v === '2000-01-01T00:00:00.000Z')
		return;
	if (Array.isArray(v)) {
		if (v.length > 10) throw new TypeError('Synthetic array limit.');
		for (const item of v) assertSyntheticBase(item, depth + 1, count);
		return;
	}
	if (!object(v)) throw new TypeError('Non-synthetic scalar forbidden.');
	for (const [k, item] of Object.entries(v)) {
		if (!safeKey(k)) throw new TypeError('Unsafe synthetic key.');
		assertSyntheticBase(item, depth + 1, count);
	}
}
export function generateFuzzCases(base: Json, count: number, seed: string): FuzzCase[] {
	assertSyntheticBase(base);
	if (!Number.isSafeInteger(count) || count < 1 || count > 200 || !hex(seed))
		throw new TypeError('Invalid fuzz bounds.');
	const paths: string[][] = [];
	collect(base, [], paths);
	const firstString = paths.find((path) => typeof at(base, path) === 'string') ?? [];
	const firstArray = paths.find((path) => Array.isArray(at(base, path))) ?? [];
	const firstDate =
		paths.find((path) => at(base, path) === '2000-01-01T00:00:00.000Z') ?? firstString;
	const firstPaths = [[], firstString, firstArray, firstDate];
	const seen = new Set<string>(),
		result: FuzzCase[] = [];
	for (let i = 0; result.length < count && i < count * 32; i++) {
		const category = cats[i % cats.length],
			offset = parseInt(seed.slice((i % 8) * 8, (i % 8) * 8 + 8), 16);
		// First four cases target the root so every category is exercised even
		// for tiny fixtures; subsequent cases choose deterministic field paths.
		const path = i < 4 ? firstPaths[i] : paths[(offset + i) % paths.length],
			payload = replace(base, path, mutation(category, at(base, path), i));
		const json = canonical(payload);
		if (Buffer.byteLength(json) > 524288) continue;
		const digest = syntheticDigest(payload);
		if (seen.has(digest)) continue;
		seen.add(digest);
		result.push({
			id: syntheticDigest([seed, result.length, category, path, digest]),
			category,
			path,
			payload,
			digest,
		});
	}
	if (result.length !== count)
		throw new TypeError('Could not generate distinct bounded fuzz cases.');
	return result;
}
export type EncryptedSyntheticFixture = {
	keyId: string;
	ivHex: string;
	tagHex: string;
	ciphertextHex: string;
};
function aad(tenantId: string, fixtureId: string, keyId: string) {
	if (!ref(tenantId) || !hex(fixtureId) || !ref(keyId))
		throw new TypeError('Invalid fixture scope.');
	return Buffer.from(JSON.stringify(['nrj8n-f71-fixture-v1', tenantId, fixtureId, keyId]));
}
export function sealSyntheticFixture(
	tenantId: string,
	fixtureId: string,
	keyId: string,
	key: Buffer,
	fixture: Json,
): EncryptedSyntheticFixture {
	assertSyntheticBase(fixture);
	if (!Buffer.isBuffer(key) || key.length !== 32) throw new TypeError('Fixture key unavailable.');
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', key, iv);
	cipher.setAAD(aad(tenantId, fixtureId, keyId));
	const ciphertext = Buffer.concat([cipher.update(canonical(fixture), 'utf8'), cipher.final()]);
	return {
		keyId,
		ivHex: iv.toString('hex'),
		tagHex: cipher.getAuthTag().toString('hex'),
		ciphertextHex: ciphertext.toString('hex'),
	};
}
export function openSyntheticFixture(
	tenantId: string,
	fixtureId: string,
	key: Buffer,
	sealed: EncryptedSyntheticFixture,
): Json {
	if (
		!Buffer.isBuffer(key) ||
		key.length !== 32 ||
		!/^([a-f0-9]{24})$/.test(sealed.ivHex) ||
		!/^([a-f0-9]{32})$/.test(sealed.tagHex) ||
		sealed.ciphertextHex.length > 524288 ||
		!/^(?:[a-f0-9]{2})+$/.test(sealed.ciphertextHex)
	)
		throw new TypeError('Invalid encrypted fixture.');
	const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.ivHex, 'hex'));
	decipher.setAAD(aad(tenantId, fixtureId, sealed.keyId));
	decipher.setAuthTag(Buffer.from(sealed.tagHex, 'hex'));
	const text = Buffer.concat([
		decipher.update(Buffer.from(sealed.ciphertextHex, 'hex')),
		decipher.final(),
	]).toString('utf8');
	const fixture = JSON.parse(text) as Json;
	assertSyntheticBase(fixture);
	return fixture;
}
export type SandboxOutcome = 'passed' | 'handled_error' | 'crash' | 'timeout';
export type SandboxReceipt = {
	tenantId: string;
	workflowId: string;
	revision: string;
	fixtureId: string;
	caseId: string;
	caseDigest: string;
	operationId: string;
	receiptId: string;
	keyId: string;
	networkDisabled: true;
	liveCredentialsDisabled: true;
	syntheticOnly: true;
	outcome: SandboxOutcome;
	durationMs: number;
	signatureHex: string;
};
export function sandboxSigningBytes(r: Omit<SandboxReceipt, 'signatureHex'>) {
	return Buffer.from(
		JSON.stringify([
			'nrj8n-f71-sandbox-v1',
			r.tenantId,
			r.workflowId,
			r.revision,
			r.fixtureId,
			r.caseId,
			r.caseDigest,
			r.operationId,
			r.receiptId,
			r.keyId,
			r.networkDisabled,
			r.liveCredentialsDisabled,
			r.syntheticOnly,
			r.outcome,
			r.durationMs,
		]),
		'utf8',
	);
}
export function verifySandboxReceipt(
	r: SandboxReceipt,
	expected: Pick<
		SandboxReceipt,
		'tenantId' | 'workflowId' | 'revision' | 'fixtureId' | 'caseId' | 'caseDigest' | 'operationId'
	>,
	key: KeyObject,
) {
	if (
		!object(r) ||
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'workflowId',
				'revision',
				'fixtureId',
				'caseId',
				'caseDigest',
				'operationId',
				'receiptId',
				'keyId',
				'networkDisabled',
				'liveCredentialsDisabled',
				'syntheticOnly',
				'outcome',
				'durationMs',
				'signatureHex',
			]
				.sort()
				.join(',') ||
		Object.entries(expected).some(([k, v]) => r[k as keyof typeof expected] !== v) ||
		!ref(r.receiptId) ||
		!ref(r.keyId) ||
		!Object.is(r.networkDisabled, true) ||
		!Object.is(r.liveCredentialsDisabled, true) ||
		!Object.is(r.syntheticOnly, true) ||
		!['passed', 'handled_error', 'crash', 'timeout'].includes(r.outcome) ||
		!Number.isSafeInteger(r.durationMs) ||
		r.durationMs < 0 ||
		r.durationMs > 60000 ||
		!/^[a-f0-9]{128}$/.test(r.signatureHex) ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, sandboxSigningBytes(r), key, Buffer.from(r.signatureHex, 'hex'))
	)
		throw new TypeError('Invalid sandbox execution evidence.');
	return r;
}
