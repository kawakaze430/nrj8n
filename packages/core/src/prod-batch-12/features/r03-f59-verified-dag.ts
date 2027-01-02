import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

export type Scalar = string | number | boolean | null;
export type ValueType = 'string' | 'number' | 'integer' | 'boolean' | 'null';
export type FieldShape = Record<string, ValueType>;
export type InputBinding =
	| { kind: 'literal'; value: Scalar }
	| { kind: 'sample'; field: string }
	| { kind: 'step'; stepId: string; field: string };
export interface CandidateNode {
	id: string;
	operationRef: string;
	parameters: Record<string, InputBinding>;
}
export interface CandidateEdge {
	from: string;
	to: string;
}
export interface CandidateDag {
	nodes: CandidateNode[];
	edges: CandidateEdge[];
}
export interface OperationContract {
	operationRef: string;
	nodeType: string;
	nodeVersion: number;
	effect: 'pure' | 'read' | 'write';
	inputs: FieldShape;
	requiredInputs: string[];
	outputs: FieldShape;
	requiredCredentialTypes: string[];
}
export interface VerifiedDagNode {
	id: string;
	operationRef: string;
	nodeType: string;
	nodeVersion: number;
	effect: OperationContract['effect'];
	parameters: Record<string, InputBinding>;
	inputTypes: FieldShape;
	outputTypes: FieldShape;
	requiredCredentialTypes: string[];
}
export interface VerifiedDag {
	nodes: VerifiedDagNode[];
	edges: CandidateEdge[];
	topologicalOrder: string[];
	requiredCredentialTypes: string[];
	digest: string;
}
const ref = /^[A-Za-z0-9_.:/-]{1,160}$/;
const field = (s: string) =>
	/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(s) && !['__proto__', 'prototype', 'constructor'].includes(s);
const types = new Set<ValueType>(['string', 'number', 'integer', 'boolean', 'null']);
const hex = (s: unknown) => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
export const dagDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
function object(v: unknown): v is Record<string, unknown> {
	return (
		!!v &&
		typeof v === 'object' &&
		!Array.isArray(v) &&
		(Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null)
	);
}
function validateShape(s: FieldShape) {
	if (
		!object(s) ||
		Object.keys(s).length > 64 ||
		Object.entries(s).some(([k, v]) => !field(k) || !types.has(v))
	)
		throw Error('Invalid typed field contract.');
}
function valueType(v: unknown): ValueType {
	if (v === null) return 'null';
	if (typeof v === 'boolean') return 'boolean';
	if (
		typeof v === 'number' &&
		Number.isFinite(v) &&
		(!Number.isInteger(v) || Number.isSafeInteger(v))
	)
		return Number.isSafeInteger(v) ? 'integer' : 'number';
	if (
		typeof v === 'string' &&
		v.length <= 4096 &&
		!v.startsWith('=') &&
		!v.includes('{{') &&
		!v.includes('}}')
	)
		return 'string';
	throw Error('Invalid literal or executable expression.');
}
const compatible = (actual: ValueType, expected: ValueType) =>
	actual === expected || (actual === 'integer' && expected === 'number');
function checkBinding(b: InputBinding) {
	if (!object(b)) throw Error('Invalid symbolic binding.');
	const keys = Object.keys(b).sort().join(',');
	switch (b.kind) {
		case 'literal':
			if (keys !== 'kind,value') throw Error('Invalid literal binding.');
			valueType(b.value);
			return;
		case 'sample':
			if (keys !== 'field,kind' || !field(b.field)) throw Error('Invalid sample field.');
			return;
		case 'step':
			if (keys !== 'field,kind,stepId' || !field(b.field) || !field(b.stepId))
				throw Error('Invalid prior-step field.');
			return;
		default:
			throw Error('Arbitrary code/expression forbidden.');
	}
}
/** Restricted symbolic AST, not model-provided executable JavaScript. */
export function compileSafeExpression(b: InputBinding) {
	checkBinding(b);
	if (b.kind === 'literal') return { kind: 'literal' as const, value: b.value };
	if (b.kind === 'sample')
		return { kind: 'reference' as const, expression: '={{ $json["' + b.field + '"] }}' };
	return {
		kind: 'reference' as const,
		expression: "={{ $('" + b.stepId + "').first().json[" + JSON.stringify(b.field) + '] }}',
	};
}
function validateCandidate(
	candidate: CandidateDag,
	contracts: readonly OperationContract[],
	sample: FieldShape,
) {
	validateShape(sample);
	if (
		!object(candidate) ||
		Object.keys(candidate).sort().join(',') !== 'edges,nodes' ||
		!Array.isArray(candidate.nodes) ||
		candidate.nodes.length < 1 ||
		candidate.nodes.length > 64 ||
		!Array.isArray(candidate.edges) ||
		candidate.edges.length > 256 ||
		contracts.length > 200
	)
		throw Error('DAG exceeds bounds.');
}
function buildRegistry(contracts: readonly OperationContract[]) {
	const registry = new Map<string, OperationContract>();
	for (const c of contracts) {
		if (
			!ref.test(c.operationRef) ||
			registry.has(c.operationRef) ||
			!ref.test(c.nodeType) ||
			!Number.isFinite(c.nodeVersion) ||
			c.nodeVersion < 1 ||
			c.nodeVersion > 100 ||
			!['pure', 'read', 'write'].includes(c.effect) ||
			!Array.isArray(c.requiredInputs) ||
			!Array.isArray(c.requiredCredentialTypes) ||
			c.requiredCredentialTypes.length > 12 ||
			!c.requiredCredentialTypes.every((x) => ref.test(x))
		)
			throw Error('Invalid authoritative node contract.');
		validateShape(c.inputs);
		validateShape(c.outputs);
		if (!c.requiredInputs.every((k) => Object.hasOwn(c.inputs, k)))
			throw Error('Invalid required inputs.');
		registry.set(c.operationRef, c);
	}
	return registry;
}
function buildNodes(candidate: CandidateDag, registry: Map<string, OperationContract>) {
	const nodes = new Map<string, VerifiedDagNode>(),
		degrees = new Map<string, number>(),
		parents = new Map<string, string[]>(),
		children = new Map<string, string[]>();
	for (const n of candidate.nodes) {
		if (
			!object(n) ||
			Object.keys(n).sort().join(',') !== 'id,operationRef,parameters' ||
			!field(n.id) ||
			nodes.has(n.id) ||
			!object(n.parameters) ||
			Object.keys(n.parameters).length > 64
		)
			throw Error('Invalid or duplicate node.');
		const c = registry.get(n.operationRef);
		if (!c) throw Error('Unapproved operation.');
		if (
			c.requiredInputs.some((k) => !Object.hasOwn(n.parameters, k)) ||
			Object.keys(n.parameters).some((k) => !Object.hasOwn(c.inputs, k))
		)
			throw Error('Parameter contract mismatch.');
		nodes.set(n.id, {
			id: n.id,
			operationRef: c.operationRef,
			nodeType: c.nodeType,
			nodeVersion: c.nodeVersion,
			effect: c.effect,
			parameters: n.parameters,
			inputTypes: { ...c.inputs },
			outputTypes: { ...c.outputs },
			requiredCredentialTypes: [...new Set(c.requiredCredentialTypes)].sort(compare),
		});
		degrees.set(n.id, 0);
		parents.set(n.id, []);
		children.set(n.id, []);
	}
	return { nodes, degrees, parents, children };
}
function buildEdges(candidate: CandidateDag, graph: ReturnType<typeof buildNodes>) {
	const { nodes, degrees, parents, children } = graph;
	const seen = new Set<string>(),
		edges = candidate.edges
			.map((e) => {
				if (
					!object(e) ||
					Object.keys(e).sort().join(',') !== 'from,to' ||
					!nodes.has(e.from) ||
					!nodes.has(e.to) ||
					e.from === e.to
				)
					throw Error('Invalid DAG edge.');
				const key = e.from + '|' + e.to;
				if (seen.has(key)) throw Error('Duplicate DAG edge.');
				seen.add(key);
				parents.get(e.to)?.push(e.from);
				children.get(e.from)?.push(e.to);
				degrees.set(e.to, (degrees.get(e.to) ?? 0) + 1);
				return { from: e.from, to: e.to };
			})
			.sort((a, b) => compare(a.from, b.from) || compare(a.to, b.to));
	return edges;
}
function orderGraph(graph: ReturnType<typeof buildNodes>) {
	const { nodes, degrees, children } = graph;
	const q = [...nodes.keys()].filter((id) => degrees.get(id) === 0).sort(compare),
		order: string[] = [];
	while (q.length) {
		const id = q.shift();
		if (!id) break;
		order.push(id);
		for (const child of children.get(id) ?? []) {
			const d = (degrees.get(child) ?? 0) - 1;
			degrees.set(child, d);
			if (d === 0) {
				q.push(child);
				q.sort(compare);
			}
		}
	}
	if (order.length !== nodes.size) throw Error('Candidate graph contains a cycle.');
	return order;
}
function verifyBindings(
	graph: ReturnType<typeof buildNodes>,
	registry: Map<string, OperationContract>,
	order: string[],
	sample: FieldShape,
) {
	const { nodes, parents } = graph;
	const ancestors = new Map<string, Set<string>>();
	for (const id of order) {
		const upstream = new Set<string>();
		for (const parent of parents.get(id) ?? []) {
			upstream.add(parent);
			for (const a of ancestors.get(parent) ?? []) upstream.add(a);
		}
		ancestors.set(id, upstream);
		const n = nodes.get(id),
			c = n && registry.get(n.operationRef);
		if (!n || !c) throw Error('Graph contract missing.');
		for (const [k, b] of Object.entries(n.parameters)) {
			checkBinding(b);
			let actual: ValueType | undefined;
			if (b.kind === 'literal') actual = valueType(b.value);
			else if (b.kind === 'sample') {
				if ((parents.get(id)?.length ?? 0) === 0 && Object.hasOwn(sample, b.field))
					actual = sample[b.field];
			} else if (upstream.has(b.stepId)) {
				const parent = nodes.get(b.stepId);
				if (parent && Object.hasOwn(parent.outputTypes, b.field))
					actual = parent.outputTypes[b.field];
			}
			if (!actual || !compatible(actual, c.inputs[k]))
				throw Error('Cross-branch, missing field or incompatible expression.');
			compileSafeExpression(b);
		}
	}
}
export function compileVerifiedDag(
	candidate: CandidateDag,
	contracts: readonly OperationContract[],
	sample: FieldShape,
): VerifiedDag {
	validateCandidate(candidate, contracts, sample);
	const registry = buildRegistry(contracts);
	const graph = buildNodes(candidate, registry);
	const edges = buildEdges(candidate, graph);
	const order = orderGraph(graph);
	verifyBindings(graph, registry, order, sample);
	const { nodes } = graph;
	const result = {
		nodes: order.map((id) => {
			const n = nodes.get(id);
			if (!n) throw Error('Missing node');
			return n;
		}),
		edges,
		topologicalOrder: order,
		requiredCredentialTypes: [
			...new Set([...nodes.values()].flatMap((n) => n.requiredCredentialTypes)),
		].sort(compare),
	};
	return { ...result, digest: dagDigest(result) };
}
/** Local mock interpreter: fixture outputs only, no providers or credentials. */
export function mockRunVerifiedDag(
	graph: VerifiedDag,
	sample: Record<string, Scalar>,
	fixtures: Readonly<Record<string, Record<string, Scalar>>>,
) {
	const results = new Map<string, Record<string, Scalar>>(),
		trace: Array<{ nodeId: string; parameterDigest: string; outputDigest: string }> = [];
	for (const n of graph.nodes) {
		const params: Record<string, Scalar> = Object.create(null);
		for (const [k, b] of Object.entries(n.parameters)) {
			const source = b.kind === 'step' ? results.get(b.stepId) : sample;
			if (b.kind === 'literal') params[k] = b.value;
			else {
				if (!source || !Object.hasOwn(source, b.field)) throw Error('Mock reference missing.');
				params[k] = source[b.field];
			}
			if (!compatible(valueType(params[k]), n.inputTypes[k]))
				throw Error('Mock input contract mismatch.');
		}
		const output = Object.hasOwn(fixtures, n.operationRef) ? fixtures[n.operationRef] : undefined;
		if (
			!output ||
			Object.keys(output).length !== Object.keys(n.outputTypes).length ||
			Object.keys(n.outputTypes).some(
				(k) => !Object.hasOwn(output, k) || !compatible(valueType(output[k]), n.outputTypes[k]),
			)
		)
			throw Error('Mock output contract mismatch.');
		results.set(n.id, { ...output });
		trace.push({
			nodeId: n.id,
			parameterDigest: dagDigest(params),
			outputDigest: dagDigest(output),
		});
	}
	return { trace, digest: dagDigest(trace) };
}
export interface SandboxBinding {
	tenantId: string;
	workspaceId: string;
	runId: string;
	graphDigest: string;
	sampleDigest: string;
	operationId: string;
}
export interface DagSandboxReceipt extends SandboxBinding {
	keyId: string;
	receiptId: string;
	networkDisabled: true;
	liveCredentialsDisabled: true;
	externalWrites: number;
	durationMs: number;
	steps: Array<{ nodeId: string; status: 'passed' | 'failed'; outputDigest: string }>;
}
function receiptBytes(r: DagSandboxReceipt) {
	if (
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'workspaceId',
				'runId',
				'graphDigest',
				'sampleDigest',
				'operationId',
				'keyId',
				'receiptId',
				'networkDisabled',
				'liveCredentialsDisabled',
				'externalWrites',
				'durationMs',
				'steps',
			]
				.sort()
				.join(',') ||
		![r.tenantId, r.workspaceId, r.runId, r.keyId, r.receiptId].every((x) => ref.test(x)) ||
		![r.graphDigest, r.sampleDigest, r.operationId].every(hex) ||
		!Object.is(r.networkDisabled, true) ||
		!Object.is(r.liveCredentialsDisabled, true) ||
		!Number.isSafeInteger(r.externalWrites) ||
		r.externalWrites < 0 ||
		!Number.isFinite(r.durationMs) ||
		r.durationMs < 0 ||
		r.durationMs > 3600000 ||
		!Array.isArray(r.steps) ||
		r.steps.length < 1 ||
		r.steps.length > 64 ||
		r.steps.some(
			(s) =>
				Object.keys(s).sort().join(',') !== 'nodeId,outputDigest,status' ||
				!field(s.nodeId) ||
				!['passed', 'failed'].includes(s.status) ||
				!hex(s.outputDigest),
		)
	)
		throw Error('Invalid sandbox evidence.');
	return Buffer.from(canonicalNrj8nJson(['f59-daytona-v1', r]));
}
export function signDagSandboxReceipt(r: DagSandboxReceipt, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid sandbox signer.');
	return sign(null, receiptBytes(r), key).toString('hex');
}
export function verifyDagSandboxReceipt(
	r: DagSandboxReceipt,
	b: SandboxBinding,
	order: readonly string[],
	signature: string,
	key: KeyObject,
) {
	if (
		Object.keys(b).some((k) => r[k as keyof SandboxBinding] !== b[k as keyof SandboxBinding]) ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, receiptBytes(r), key, Buffer.from(signature, 'hex')) ||
		r.steps.length !== order.length ||
		r.steps.some((s, i) => s.nodeId !== order[i])
	)
		throw Error('Sandbox receipt signature, scope or step inventory mismatch.');
	return {
		passed: r.externalWrites === 0 && r.steps.every((s) => s.status === 'passed'),
		failedSteps: r.steps.filter((s) => s.status === 'failed').length,
		externalWrites: r.externalWrites,
		durationMs: r.durationMs,
	};
}

export interface GenerationBinding {
	tenantId: string;
	workspaceId: string;
	runId: string;
	modelRef: string;
	inputDigest: string;
	operationId: string;
}
export interface GenerationReceipt extends GenerationBinding {
	candidateDigest: string;
	receiptId: string;
	keyId: string;
}
function generationBytes(r: GenerationReceipt) {
	if (
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'workspaceId',
				'runId',
				'modelRef',
				'inputDigest',
				'operationId',
				'candidateDigest',
				'receiptId',
				'keyId',
			]
				.sort()
				.join(',') ||
		![r.tenantId, r.workspaceId, r.runId, r.modelRef, r.receiptId, r.keyId].every((x) =>
			ref.test(x),
		) ||
		![r.inputDigest, r.operationId, r.candidateDigest].every(hex)
	)
		throw Error('Invalid model generation receipt.');
	return Buffer.from(canonicalNrj8nJson(['f59-r38-generation-v1', r]));
}
export function signGenerationReceipt(r: GenerationReceipt, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid model signer.');
	return sign(null, generationBytes(r), key).toString('hex');
}
export function verifyGenerationReceipt(
	r: GenerationReceipt,
	b: GenerationBinding,
	candidate: CandidateDag,
	signature: string,
	key: KeyObject,
) {
	if (
		Object.keys(b).some(
			(k) => r[k as keyof GenerationBinding] !== b[k as keyof GenerationBinding],
		) ||
		r.candidateDigest !== dagDigest(candidate) ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, generationBytes(r), key, Buffer.from(signature, 'hex'))
	)
		throw Error('Model generation signature or candidate binding invalid.');
}
