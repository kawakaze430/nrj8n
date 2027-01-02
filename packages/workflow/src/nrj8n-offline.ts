export type OfflineJson =
	| null
	| boolean
	| number
	| string
	| OfflineJson[]
	| { [key: string]: OfflineJson };
export interface OfflineDraftMutation {
	sequence: number;
	mutationId: string;
	kind: 'workflow-draft' | 'settings-draft';
	resourceRef: string;
	expectedRevision: number;
	payload: OfflineJson;
}
export interface OfflineMutationReceipt {
	sequence: number;
	mutationId: string;
	digest: string;
	newRevision: number;
}
export interface OfflineDeviceScope {
	tenantId: string;
	actorId: string;
	workspaceId: string;
	deviceRef: string;
}
const ref = /^[A-Za-z0-9_.:/-]{1,160}$/;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function isOfflineScalar(value: unknown): value is null | boolean | number {
	return (
		value === null ||
		typeof value === 'boolean' ||
		(typeof value === 'number' &&
			Number.isFinite(value) &&
			(!Number.isInteger(value) || Number.isSafeInteger(value)))
	);
}
function isPlainOfflineObject(value: unknown): value is Record<string, unknown> {
	if (value === null || typeof value !== 'object') return false;
	const prototype = Object.getPrototypeOf(value);
	return prototype === Object.prototype || prototype === null;
}
export function canonicalOfflineJson(value: unknown) {
	const budget = { nodes: 0, bytes: 0 };
	const visit = (v: unknown, depth: number): string => {
		if (depth > 24 || ++budget.nodes > 10000) throw Error('Offline JSON complexity exceeded.');
		if (isOfflineScalar(v)) return JSON.stringify(v);
		if (typeof v === 'string') {
			budget.bytes += new TextEncoder().encode(v).length;
			if (budget.bytes > 65536) throw Error('Offline payload too large.');
			return JSON.stringify(v);
		}
		if (Array.isArray(v)) {
			const items: string[] = [];
			for (let i = 0; i < v.length; i++) {
				const d = Object.getOwnPropertyDescriptor(v, i);
				if (!d || !('value' in d)) throw Error('Sparse/accessor offline input.');
				items.push(visit(d.value, depth + 1));
			}
			return '[' + items.join(',') + ']';
		}
		if (!isPlainOfflineObject(v)) throw Error('Offline data must be plain JSON.');
		const keys = Object.keys(v).sort(),
			items: string[] = [];
		for (const k of keys) {
			if (['__proto__', 'constructor', 'prototype'].includes(k) || k.length > 128)
				throw Error('Unsafe offline key.');
			const d = Object.getOwnPropertyDescriptor(v, k);
			if (!d || !('value' in d)) throw Error('Accessor offline input.');
			budget.bytes += new TextEncoder().encode(k).length;
			if (budget.bytes > 65536) throw Error('Offline payload too large.');
			items.push(JSON.stringify(k) + ':' + visit(d.value, depth + 1));
		}
		return '{' + items.join(',') + '}';
	};
	const json = visit(value, 0);
	if (new TextEncoder().encode(json).length > 65536) throw Error('Offline payload too large.');
	return json;
}
export function validateOfflineScope(raw: unknown): OfflineDeviceScope {
	if (
		!raw ||
		typeof raw !== 'object' ||
		Array.isArray(raw) ||
		Object.keys(raw).sort().join(',') !== 'actorId,deviceRef,tenantId,workspaceId'
	)
		throw Error('Invalid offline device scope.');
	const s = raw as OfflineDeviceScope;
	if (
		![s.actorId, s.deviceRef, s.tenantId, s.workspaceId].every(
			(v) => typeof v === 'string' && ref.test(v),
		)
	)
		throw Error('Invalid offline scope reference.');
	return s;
}
export function validateOfflineMutation(raw: unknown): OfflineDraftMutation {
	if (
		!raw ||
		typeof raw !== 'object' ||
		Array.isArray(raw) ||
		Object.keys(raw).sort().join(',') !==
			'expectedRevision,kind,mutationId,payload,resourceRef,sequence'
	)
		throw Error('Invalid exact offline mutation.');
	const m = raw as OfflineDraftMutation;
	if (
		!Number.isSafeInteger(m.sequence) ||
		m.sequence < 1 ||
		typeof m.mutationId !== 'string' ||
		!uuid.test(m.mutationId) ||
		!['workflow-draft', 'settings-draft'].includes(m.kind) ||
		typeof m.resourceRef !== 'string' ||
		!ref.test(m.resourceRef) ||
		!Number.isSafeInteger(m.expectedRevision) ||
		m.expectedRevision < 0 ||
		m.expectedRevision >= Number.MAX_SAFE_INTEGER
	)
		throw Error('Invalid offline draft mutation scope.');
	canonicalOfflineJson(m);
	return m;
}
export function canonicalOfflineMutation(raw: unknown) {
	return canonicalOfflineJson(validateOfflineMutation(raw));
}
export function validateOfflineReceipt(raw: unknown): OfflineMutationReceipt {
	if (
		!raw ||
		typeof raw !== 'object' ||
		Array.isArray(raw) ||
		Object.keys(raw).sort().join(',') !== 'digest,mutationId,newRevision,sequence'
	)
		throw Error('Invalid offline receipt.');
	const r = raw as OfflineMutationReceipt;
	if (
		!Number.isSafeInteger(r.sequence) ||
		r.sequence < 1 ||
		typeof r.mutationId !== 'string' ||
		!uuid.test(r.mutationId) ||
		typeof r.digest !== 'string' ||
		!/^[a-f0-9]{64}$/.test(r.digest) ||
		!Number.isSafeInteger(r.newRevision) ||
		r.newRevision < 1
	)
		throw Error('Invalid offline receipt scope.');
	return r;
}
