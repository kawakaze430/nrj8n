import { createHash } from 'node:crypto';

export type CrdtValue =
	| null
	| boolean
	| number
	| string
	| CrdtValue[]
	| { [key: string]: CrdtValue };
export type StateVector = Record<string, number>;
export interface CausalOperation {
	clientId: string;
	seq: number;
	deps: StateVector;
	nodeId: string;
	field: string;
	kind: 'set' | 'delete';
	value: CrdtValue;
}
export interface RegisterValue {
	clientId: string;
	seq: number;
	kind: 'set' | 'delete';
	value: CrdtValue;
}
export interface Register {
	nodeId: string;
	field: string;
	values: RegisterValue[];
}
export interface CausalState {
	vector: StateVector;
	registers: Register[];
}
const identifier = (v: string) =>
	typeof v === 'string' &&
	/^[a-zA-Z0-9_.:-]{1,128}$/.test(v) &&
	!['__proto__', 'prototype', 'constructor'].includes(v);
function clock(v: number) {
	return Number.isSafeInteger(v) && v >= 0 && v <= 1_000_000_000;
}
function canonical(value: unknown, depth = 0): string {
	if (depth > 12) throw new Error('CRDT value depth limit exceeded.');
	if (
		value === null ||
		typeof value === 'string' ||
		typeof value === 'boolean' ||
		(typeof value === 'number' && Number.isFinite(value))
	)
		return JSON.stringify(value);
	if (Array.isArray(value)) {
		if (
			value.length > 1024 ||
			Object.keys(value).length !== value.length ||
			Array.from({ length: value.length }, (_, i) => i).some((i) => !Object.hasOwn(value, i))
		)
			throw new Error('Invalid CRDT array.');
		return '[' + value.map((v) => canonical(v, depth + 1)).join(',') + ']';
	}
	if (
		value &&
		typeof value === 'object' &&
		(Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
	) {
		const obj = value as Record<string, unknown>,
			keys = Object.keys(obj).sort();
		if (
			keys.length > 1024 ||
			keys.some((k) => ['__proto__', 'prototype', 'constructor'].includes(k))
		)
			throw new Error('Invalid CRDT keys.');
		return (
			'{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(obj[k], depth + 1)).join(',') + '}'
		);
	}
	throw new Error('Invalid CRDT value.');
}
function validateVector(vector: StateVector) {
	if (
		!vector ||
		typeof vector !== 'object' ||
		Array.isArray(vector) ||
		(Object.getPrototypeOf(vector) !== Object.prototype &&
			Object.getPrototypeOf(vector) !== null) ||
		Object.keys(vector).length > 100 ||
		Object.entries(vector).some(([key, v]) => !identifier(key) || !clock(v))
	)
		throw new Error('Invalid causal vector.');
}
export function mergeStateVectors(base: StateVector, delta: StateVector): StateVector {
	validateVector(base);
	validateVector(delta);
	const keys = Array.from(new Set([...Object.keys(base), ...Object.keys(delta)])).sort();
	if (keys.length > 100) throw new Error('CRDT client limit exceeded.');
	return Object.fromEntries(keys.map((k) => [k, Math.max(base[k] ?? 0, delta[k] ?? 0)]));
}
export function emptyCausalState(): CausalState {
	return { vector: {}, registers: [] };
}
export function validateOperation(op: CausalOperation) {
	if (
		!op ||
		!identifier(op.clientId) ||
		!identifier(op.nodeId) ||
		!identifier(op.field) ||
		!clock(op.seq) ||
		op.seq < 1 ||
		!['set', 'delete'].includes(op.kind) ||
		(op.kind === 'delete' && op.value !== null)
	)
		throw new Error('Invalid CRDT operation.');
	validateVector(op.deps);
	if ((op.deps[op.clientId] ?? 0) !== op.seq - 1) throw new Error('Invalid causal predecessor.');
	if (Buffer.byteLength(canonical(op.value), 'utf8') > 8192)
		throw new Error('CRDT operation exceeds payload limit.');
}
export function operationDigest(op: CausalOperation) {
	validateOperation(op);
	// Fixed projection, no extra unsignaled fields.
	return createHash('sha256')
		.update(
			canonical({
				clientId: op.clientId,
				seq: op.seq,
				deps: op.deps,
				nodeId: op.nodeId,
				field: op.field,
				kind: op.kind,
				value: op.value,
			}),
		)
		.digest('hex');
}
export function causalStateDigest(state: CausalState) {
	return createHash('sha256').update(canonical(state)).digest('hex');
}
function compare(a: string, b: string) {
	return a < b ? -1 : a > b ? 1 : 0;
}
/** Multi-value register CRDT. Causal overwrite removes only values the editor
 * had observed; concurrent set/delete values survive as explicit conflicts.
 * Missing dependencies must be replayed before applying; no clock-only merges
 * invent edits. Exact duplicate handling is in the durable operation journal. */
export function applyCausalOperation(state: CausalState, op: CausalOperation): CausalState {
	validateVector(state.vector);
	validateOperation(op);
	if (op.seq !== (state.vector[op.clientId] ?? 0) + 1)
		throw new Error('CRDT sequence replay or gap.');
	for (const [client, seq] of Object.entries(op.deps))
		if (seq > (state.vector[client] ?? 0)) throw new Error('CRDT missing causal dependency.');
	const vector = mergeStateVectors(state.vector, { [op.clientId]: op.seq });
	const registers = state.registers.map((r) => ({
		...r,
		values: r.values.map((v) => ({ ...v, value: JSON.parse(canonical(v.value)) as CrdtValue })),
	}));
	const existing = registers.find((r) => r.nodeId === op.nodeId && r.field === op.field);
	const values = (existing?.values ?? []).filter(
		(value) => (op.deps[value.clientId] ?? 0) < value.seq,
	);
	values.push({
		clientId: op.clientId,
		seq: op.seq,
		kind: op.kind,
		value: JSON.parse(canonical(op.value)) as CrdtValue,
	});
	values.sort((a, b) => compare(a.clientId, b.clientId) || a.seq - b.seq);
	if (values.length > 100) throw new Error('CRDT concurrent register limit exceeded.');
	if (existing) existing.values = values;
	else registers.push({ nodeId: op.nodeId, field: op.field, values });
	registers.sort((a, b) => compare(a.nodeId, b.nodeId) || compare(a.field, b.field));
	const next = { vector, registers };
	if (registers.length > 1000 || Buffer.byteLength(canonical(next), 'utf8') > 524288)
		throw new Error('CRDT document size limit exceeded.');
	return next;
}
export function readRegister(state: CausalState, nodeId: string, field: string) {
	const values =
		state.registers.find((r) => r.nodeId === nodeId && r.field === field)?.values ?? [];
	if (values.length === 0) return { status: 'missing' as const };
	if (values.length > 1) return { status: 'conflict' as const, values };
	return values[0].kind === 'delete'
		? { status: 'deleted' as const }
		: { status: 'value' as const, value: values[0].value };
}
