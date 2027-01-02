import Ajv2020, { type ValidateFunction } from 'ajv/dist/2020';
import { createHash, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson, type Nrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

export const mcpContractDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const forbidden = new Set(['__proto__', 'prototype', 'constructor']);
function bounded(v: unknown, depth = 0, budget = { nodes: 0, bytes: 0 }) {
	if (depth > 24 || ++budget.nodes > 10000)
		throw new TypeError('MCP contract or payload complexity exceeded.');
	if (v === null || typeof v === 'boolean') return;
	if (
		typeof v === 'number' &&
		Number.isFinite(v) &&
		(!Number.isInteger(v) || Number.isSafeInteger(v))
	)
		return;
	if (typeof v === 'string') {
		budget.bytes += Buffer.byteLength(v);
		if (v.length > 65536 || budget.bytes > 524288)
			throw new TypeError('MCP payload limit exceeded.');
		return;
	}
	if (Array.isArray(v)) {
		for (let i = 0; i < v.length; i++) {
			const d = Object.getOwnPropertyDescriptor(v, i);
			if (!d || !('value' in d)) throw new TypeError('Sparse/accessor arrays prohibited.');
			bounded(d.value, depth + 1, budget);
		}
		return;
	}
	boundedObject(v, depth, budget);
}
function boundedObject(v: unknown, depth: number, budget: { nodes: number; bytes: number }) {
	if (
		!v ||
		typeof v !== 'object' ||
		(Object.getPrototypeOf(v) !== Object.prototype && Object.getPrototypeOf(v) !== null)
	)
		throw new TypeError('MCP payload must be plain JSON.');
	for (const k of Object.keys(v)) {
		if (forbidden.has(k) || k.length > 128 || [...k].some((c) => c.charCodeAt(0) < 32))
			throw new TypeError('Unsafe JSON key.');
		const d = Object.getOwnPropertyDescriptor(v, k);
		if (!d || !('value' in d)) throw new TypeError('JSON accessor prohibited.');
		budget.bytes += Buffer.byteLength(k);
		if (budget.bytes > 524288) throw new TypeError('MCP payload limit exceeded.');
		bounded(d.value, depth + 1, budget);
	}
}
function inspectSchema(v: unknown, depth = 0) {
	if (typeof v === 'boolean') return;
	if (!v || typeof v !== 'object' || Array.isArray(v) || depth > 24)
		throw new TypeError('Invalid schema node.');
	const s = v as Record<string, unknown>;
	for (const k of Object.keys(s)) {
		if (
			[
				'pattern',
				'patternProperties',
				'format',
				'contentEncoding',
				'contentMediaType',
				'contentSchema',
				'$dynamicRef',
				'$recursiveRef',
				'$id',
				'$async',
			].includes(k)
		)
			throw new TypeError('Unsafe or unsupported contract keyword.');
		const item = s[k];
		if (k === '$ref' && (typeof item !== 'string' || !item.startsWith('#/') || item.length > 160))
			throw new TypeError('Only local schema references allowed.');
		if (['properties', '$defs', 'dependentSchemas'].includes(k)) {
			if (!item || typeof item !== 'object' || Array.isArray(item))
				throw new TypeError('Invalid schema map.');
			for (const child of Object.values(item)) inspectSchema(child, depth + 1);
		}
		if (
			[
				'items',
				'contains',
				'not',
				'if',
				'then',
				'else',
				'additionalProperties',
				'unevaluatedProperties',
				'unevaluatedItems',
				'propertyNames',
			].includes(k)
		)
			inspectSchema(item, depth + 1);
		if (['prefixItems', 'allOf', 'oneOf', 'anyOf'].includes(k)) {
			if (!Array.isArray(item)) throw new TypeError('Invalid schema array.');
			for (const child of item) inspectSchema(child, depth + 1);
		}
	}
}
const cache = new Map<string, ValidateFunction>();
export function compileStrictMcpSchema(schema: unknown) {
	bounded(schema);
	inspectSchema(schema);
	if (!schema || typeof schema !== 'object' || Array.isArray(schema))
		throw new TypeError('JSON Schema object required.');
	const s = schema as Record<string, unknown>;
	if (s.type !== 'object' || s.additionalProperties !== false)
		throw new TypeError('MCP root contract must be a closed object.');
	if (s.$schema !== undefined && s.$schema !== 'https://json-schema.org/draft/2020-12/schema')
		throw new TypeError('Only Draft 2020-12 supported.');
	const digest = mcpContractDigest(schema);
	const known = cache.get(digest);
	if (known) return known;
	const ajv = new Ajv2020({
		strict: true,
		allErrors: false,
		coerceTypes: false,
		useDefaults: false,
		removeAdditional: false,
		ownProperties: true,
		validateSchema: true,
	});
	const validate = ajv.compile(s);
	if (cache.size >= 128) {
		const oldest = cache.keys().next().value;
		if (oldest !== undefined) cache.delete(oldest);
	}
	cache.set(digest, validate);
	return validate;
}
export function validateMcpPayload(schema: unknown, payload: unknown) {
	bounded(payload);
	const validator = compileStrictMcpSchema(schema);
	if (!validator(payload)) throw new TypeError('MCP JSON schema validation failed.');
	return mcpContractDigest(payload);
}
export type ToolReceipt = {
	tenantId: string;
	toolName: string;
	schemaVersion: string;
	contractDigest: string;
	invocationId: string;
	operationId: string;
	inputDigest: string;
	outputDigest: string;
	outputRef: string;
	receiptId: string;
	keyId: string;
	signatureHex: string;
};
export function toolReceiptSigningBytes(r: Omit<ToolReceipt, 'signatureHex'>) {
	return Buffer.from(
		JSON.stringify([
			'nrj8n-f12-invoke-v1',
			r.tenantId,
			r.toolName,
			r.schemaVersion,
			r.contractDigest,
			r.invocationId,
			r.operationId,
			r.inputDigest,
			r.outputDigest,
			r.outputRef,
			r.receiptId,
			r.keyId,
		]),
		'utf8',
	);
}
export function verifyStoredToolReceipt(
	r: ToolReceipt,
	expected: Pick<
		ToolReceipt,
		| 'tenantId'
		| 'toolName'
		| 'schemaVersion'
		| 'contractDigest'
		| 'invocationId'
		| 'operationId'
		| 'inputDigest'
	>,
	key: KeyObject,
) {
	if (
		!r ||
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'toolName',
				'schemaVersion',
				'contractDigest',
				'invocationId',
				'operationId',
				'inputDigest',
				'outputDigest',
				'outputRef',
				'receiptId',
				'keyId',
				'signatureHex',
			]
				.sort()
				.join(',') ||
		Object.entries(expected).some(([k, v]) => r[k as keyof typeof expected] !== v) ||
		![r.outputRef, r.receiptId, r.keyId].every(
			(x) => typeof x === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(x),
		) ||
		![r.contractDigest, r.invocationId, r.operationId, r.inputDigest, r.outputDigest].every(
			(x) => typeof x === 'string' && /^[a-f0-9]{64}$/.test(x),
		) ||
		!/^([a-f0-9]{128})$/.test(r.signatureHex) ||
		key.asymmetricKeyType !== 'ed25519'
	)
		throw new TypeError('Invalid tool receipt scope.');
	if (!verify(null, toolReceiptSigningBytes(r), key, Buffer.from(r.signatureHex, 'hex')))
		throw new TypeError('Tool receipt signature invalid.');
	return r;
}
export function verifyToolReceipt(
	r: ToolReceipt,
	expected: Parameters<typeof verifyStoredToolReceipt>[1],
	schema: unknown,
	output: unknown,
	key: KeyObject,
) {
	const receipt = verifyStoredToolReceipt(r, expected, key);
	if (receipt.outputDigest !== validateMcpPayload(schema, output))
		throw new TypeError('Tool output or receipt signature invalid.');
	return receipt;
}
export type StrictMcpSchema = Nrj8nJson;
