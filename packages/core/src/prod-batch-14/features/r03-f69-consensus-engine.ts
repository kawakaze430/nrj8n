import { createHash, verify, type KeyObject } from 'node:crypto';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type ContractKind = 'object' | 'array' | 'string' | 'number' | 'integer' | 'boolean' | 'null';
export type ConsensusContract = {
	type: ContractKind;
	properties?: Record<string, ConsensusContract>;
	required?: string[];
	additionalProperties?: false;
	items?: ConsensusContract;
	minItems?: number;
	maxItems?: number;
	minLength?: number;
	maxLength?: number;
	minimum?: number;
	maximum?: number;
	enum?: Json[];
};
export type SpecialistRole = 'extractor' | 'verifier' | 'policy_critic' | 'specialist';
export type Specialist = { agentId: string; role: SpecialistRole };
export type ConsensusMode = 'majority_vote' | 'critic_pass' | 'unanimous';
export type SecureVote = {
	agentId: string;
	verdict: string;
	outputDigest: string;
	outputRef: string;
};
const allowedTypes = new Set<ContractKind>([
	'object',
	'array',
	'string',
	'number',
	'integer',
	'boolean',
	'null',
]);
const badKeys = new Set(['__proto__', 'prototype', 'constructor']);
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const hex = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const object = (v: unknown): v is Record<string, unknown> =>
	!!v &&
	typeof v === 'object' &&
	!Array.isArray(v) &&
	(Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
function safeKey(k: string) {
	return (
		k.length > 0 && k.length <= 128 && !badKeys.has(k) && ![...k].some((c) => c.charCodeAt(0) < 32)
	);
}
function bound(v: unknown, depth = 0, budget = { nodes: 0, bytes: 0 }): asserts v is Json {
	if (depth > 24 || ++budget.nodes > 10000) throw new TypeError('JSON output complexity limit.');
	if (v === null || typeof v === 'boolean') return;
	if (
		typeof v === 'number' &&
		Number.isFinite(v) &&
		(!Number.isInteger(v) || Number.isSafeInteger(v))
	)
		return;
	if (typeof v === 'string') {
		budget.bytes += Buffer.byteLength(v);
		if (v.length > 65536 || budget.bytes > 524288) throw new TypeError('JSON output length limit.');
		return;
	}
	if (Array.isArray(v)) {
		if (v.length > 1000) throw new TypeError('JSON array limit.');
		for (let i = 0; i < v.length; i++) {
			const d = Object.getOwnPropertyDescriptor(v, i);
			if (!d || !('value' in d)) throw new TypeError('Invalid JSON array.');
			bound(d.value, depth + 1, budget);
		}
		return;
	}
	if (!object(v)) throw new TypeError('Not a bounded JSON value.');
	for (const k of Object.keys(v)) {
		if (!safeKey(k)) throw new TypeError('Unsafe JSON key.');
		const d = Object.getOwnPropertyDescriptor(v, k);
		if (!d || !('value' in d)) throw new TypeError('JSON accessor forbidden.');
		budget.bytes += Buffer.byteLength(k);
		if (budget.bytes > 524288) throw new TypeError('JSON output length limit.');
		bound(d.value, depth + 1, budget);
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
export function consensusDigest(v: unknown) {
	bound(v);
	const json = canonical(v);
	if (Buffer.byteLength(json) > 1048576) throw new TypeError('JSON evidence exceeds limit.');
	return createHash('sha256').update(json).digest('hex');
}
function limits(s: Record<string, unknown>, lo: string, hi: string, integer: boolean) {
	for (const key of [lo, hi])
		if (
			s[key] !== undefined &&
			(typeof s[key] !== 'number' ||
				!Number.isFinite(s[key]) ||
				(integer && (!Number.isSafeInteger(s[key]) || Number(s[key]) < 0)))
		)
			throw new TypeError('Invalid contract bounds.');
	if (s[lo] !== undefined && s[hi] !== undefined && Number(s[lo]) > Number(s[hi]))
		throw new TypeError('Reversed contract bounds.');
}
function contractObject(s: Record<string, unknown>, depth: number, count: { value: number }) {
	if (!object(s.properties) || !Array.isArray(s.required) || s.additionalProperties !== false)
		throw new TypeError('Object contract needs closed properties and required fields.');
	if (
		s.required.some((k) => typeof k !== 'string' || !Object.hasOwn(s.properties as object, k)) ||
		new Set(s.required).size !== s.required.length
	)
		throw new TypeError('Invalid required fields.');
	for (const [k, v] of Object.entries(s.properties)) {
		if (!safeKey(k)) throw new TypeError('Unsafe contract key.');
		validateConsensusContract(v, depth + 1, count);
	}
}
export function validateConsensusContract(
	s: unknown,
	depth = 0,
	count = { value: 0 },
): asserts s is ConsensusContract {
	if (depth > 16 || ++count.value > 512 || !object(s) || !allowedTypes.has(s.type as ContractKind))
		throw new TypeError('Unsupported JSON schema type.');
	const options = new Map<ContractKind, string[]>([
		['object', ['properties', 'required', 'additionalProperties']],
		['array', ['items', 'minItems', 'maxItems']],
		['string', ['minLength', 'maxLength']],
		['number', ['minimum', 'maximum']],
		['integer', ['minimum', 'maximum']],
		['boolean', []],
		['null', []],
	]);
	if (
		Object.keys(s).some(
			(k) => !['type', 'enum', ...(options.get(s.type as ContractKind) ?? [])].includes(k),
		)
	)
		throw new TypeError('Unsupported JSON schema keyword.');
	if (s.enum !== undefined) {
		if (!Array.isArray(s.enum) || s.enum.length < 1 || s.enum.length > 128)
			throw new TypeError('Invalid enum.');
		bound(s.enum);
		if (new Set(s.enum.map((v) => canonical(v))).size !== s.enum.length)
			throw new TypeError('Duplicate enum.');
	}
	switch (s.type) {
		case 'object':
			contractObject(s, depth, count);
			break;
		case 'array':
			validateConsensusContract(s.items, depth + 1, count);
			limits(s, 'minItems', 'maxItems', true);
			break;
		case 'string':
			limits(s, 'minLength', 'maxLength', true);
			break;
		case 'number':
		case 'integer':
			limits(s, 'minimum', 'maximum', false);
			break;
	}
}
function within(v: number, min?: number, max?: number) {
	return (min === undefined || v >= min) && (max === undefined || v <= max);
}
function matches(s: ConsensusContract, v: Json): boolean {
	if (s.enum && !s.enum.some((x) => canonical(x) === canonical(v))) return false;
	switch (s.type) {
		case 'object':
			return (
				object(v) &&
				!!s.properties &&
				(s.required ?? []).every((k) => Object.hasOwn(v, k)) &&
				Object.entries(v).every(
					([k, x]) => Object.hasOwn(s.properties ?? {}, k) && matches((s.properties ?? {})[k], x),
				)
			);
		case 'array':
			return (
				Array.isArray(v) &&
				!!s.items &&
				within(v.length, s.minItems, s.maxItems) &&
				v.every((x) => matches(s.items as ConsensusContract, x))
			);
		case 'string':
			return typeof v === 'string' && within([...v].length, s.minLength, s.maxLength);
		case 'integer':
			return typeof v === 'number' && Number.isSafeInteger(v) && within(v, s.minimum, s.maximum);
		case 'number':
			return typeof v === 'number' && within(v, s.minimum, s.maximum);
		case 'boolean':
			return typeof v === 'boolean';
		case 'null':
			return v === null;
	}
}
export function assertConsensusOutput(s: unknown, v: unknown) {
	validateConsensusContract(s);
	bound(v);
	if (!matches(s, v)) throw new TypeError('Branch JSON contract violation.');
	return consensusDigest(v);
}
export function validateSpecialists(mode: ConsensusMode, agents: Specialist[], verdicts: string[]) {
	if (
		!['majority_vote', 'critic_pass', 'unanimous'].includes(mode) ||
		agents.length < 2 ||
		agents.length > 12 ||
		verdicts.length < 1 ||
		verdicts.length > 32 ||
		new Set(verdicts).size !== verdicts.length ||
		!verdicts.every(ref)
	)
		throw new TypeError('Invalid consensus policy.');
	if (
		new Set(agents.map((a) => a.agentId)).size !== agents.length ||
		agents.some(
			(a) =>
				!ref(a.agentId) ||
				!['extractor', 'verifier', 'policy_critic', 'specialist'].includes(a.role),
		)
	)
		throw new TypeError('Invalid or duplicate specialist.');
	const critics = agents.filter((a) => a.role === 'policy_critic').length;
	if (mode === 'critic_pass' && (critics === 0 || critics === agents.length))
		throw new TypeError('Candidate and critic branches required.');
	if (mode !== 'critic_pass' && critics > 0)
		throw new TypeError('Policy critics require critic_pass mode.');
}
export function selectConsensus(
	mode: ConsensusMode,
	agents: Specialist[],
	votes: SecureVote[],
	verdicts: string[],
) {
	validateSpecialists(mode, agents, verdicts);
	const voters = agents.filter((a) => a.role !== 'policy_critic');
	if (
		votes.length !== voters.length ||
		new Set(votes.map((v) => v.agentId)).size !== votes.length ||
		votes.some(
			(v) =>
				!voters.some((a) => a.agentId === v.agentId) ||
				!verdicts.includes(v.verdict) ||
				!hex(v.outputDigest) ||
				!ref(v.outputRef),
		)
	)
		throw new TypeError('Invalid or missing branch receipt.');
	const groups = new Map<string, SecureVote[]>();
	for (const v of votes) {
		const key = JSON.stringify([v.verdict, v.outputDigest]);
		groups.set(key, [...(groups.get(key) ?? []), v]);
	}
	const sorted = [...groups.values()].sort(
		(a, b) =>
			b.length - a.length ||
			(a[0].outputDigest < b[0].outputDigest ? -1 : a[0].outputDigest > b[0].outputDigest ? 1 : 0),
	);
	const top = sorted[0] ?? [];
	const accepted =
		mode === 'unanimous' ? top.length === voters.length : top.length > voters.length / 2;
	if (!accepted) return { accepted: false, winner: null, agreements: top.length };
	const winner = [...top].sort((a, b) =>
		a.agentId < b.agentId ? -1 : a.agentId > b.agentId ? 1 : 0,
	)[0];
	return { accepted: true, winner, agreements: top.length };
}
export type BranchReceipt = {
	tenantId: string;
	workflowId: string;
	executionId: string;
	runId: string;
	operationId: string;
	agentId: string;
	role: SpecialistRole;
	contractDigest: string;
	inputDigest: string;
	candidateDigest: string | null;
	verdict: string;
	outputDigest: string;
	outputRef: string;
	receiptId: string;
	keyId: string;
	signatureHex: string;
};
export function branchSigningBytes(r: Omit<BranchReceipt, 'signatureHex'>) {
	return Buffer.from(
		JSON.stringify([
			'nrj8n-f69-branch-v1',
			r.tenantId,
			r.workflowId,
			r.executionId,
			r.runId,
			r.operationId,
			r.agentId,
			r.role,
			r.contractDigest,
			r.inputDigest,
			r.candidateDigest,
			r.verdict,
			r.outputDigest,
			r.outputRef,
			r.receiptId,
			r.keyId,
		]),
		'utf8',
	);
}
export function verifyBranchReceipt(
	r: BranchReceipt,
	key: KeyObject,
	expected: Pick<
		BranchReceipt,
		| 'tenantId'
		| 'workflowId'
		| 'executionId'
		| 'runId'
		| 'operationId'
		| 'agentId'
		| 'role'
		| 'contractDigest'
		| 'inputDigest'
		| 'candidateDigest'
	>,
	contract: unknown,
	output: unknown,
) {
	if (
		!object(r) ||
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'workflowId',
				'executionId',
				'runId',
				'operationId',
				'agentId',
				'role',
				'contractDigest',
				'inputDigest',
				'candidateDigest',
				'verdict',
				'outputDigest',
				'outputRef',
				'receiptId',
				'keyId',
				'signatureHex',
			]
				.sort()
				.join(',') ||
		Object.entries(expected).some(([k, v]) => r[k as keyof typeof expected] !== v) ||
		!ref(r.receiptId) ||
		!ref(r.keyId) ||
		!ref(r.verdict) ||
		!ref(r.outputRef) ||
		!hex(r.outputDigest) ||
		!/^([a-f0-9]{128})$/.test(r.signatureHex) ||
		key.asymmetricKeyType !== 'ed25519'
	)
		throw new TypeError('Invalid branch receipt scope.');
	if (
		assertConsensusOutput(contract, output) !== r.outputDigest ||
		!verify(null, branchSigningBytes(r), key, Buffer.from(r.signatureHex, 'hex'))
	)
		throw new TypeError('Branch output or signature mismatch.');
	return {
		agentId: r.agentId,
		verdict: r.verdict,
		outputDigest: r.outputDigest,
		outputRef: r.outputRef,
	};
}
