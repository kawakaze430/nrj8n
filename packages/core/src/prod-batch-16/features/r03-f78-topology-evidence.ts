import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import { z } from 'zod';
import { summarizeTopologyPairs, type MeasuredTopologyPair } from './r03-f78-measured-metrics';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Time = z.number().int().positive(),
	Int = z.number().int().min(0).max(1_000_000_000_000);
export const TOPOLOGY_SAMPLE_SIZE = 1000;
export const TopologyKind = z.enum([
	'parallelize_branches',
	'batch_requests',
	'prefix_cache',
	'llm_to_slm_downgrade',
]);
export type TopologyKind = z.infer<typeof TopologyKind>;
const KindList = z
	.array(TopologyKind)
	.min(1)
	.max(4)
	.refine((v) => new Set(v).size === v.length);
export const TopologyScopeSchema = z
	.object({ tenantId: Ref, workspaceId: Ref, workflowId: Ref, actorId: Ref })
	.strict();
export type TopologyScope = z.infer<typeof TopologyScopeSchema>;
export const TopologyNodeSchema = z
	.object({
		id: Ref,
		nodeType: Ref,
		effect: z.enum(['pure', 'read', 'write']),
		credentialScopeDigest: Digest,
		configDigest: Digest,
		modelRef: Ref.nullable(),
		batchSize: z.number().int().min(1).max(10000),
		cacheTtlSeconds: z.number().int().min(0).max(86400),
		cacheScope: z.enum(['none', 'tenant-workflow']),
	})
	.strict();
const Edge = z.object({ from: Ref, to: Ref }).strict();
export const TopologyGraphSchema = z
	.object({
		revisionDigest: Digest,
		nodes: z.array(TopologyNodeSchema).min(1).max(100),
		edges: z.array(Edge).max(1000),
	})
	.strict();
export type TopologyGraph = z.infer<typeof TopologyGraphSchema>;
type Node = z.infer<typeof TopologyNodeSchema>;
const Metric = z
	.object({
		latencyMs: z.number().int().min(0).max(3600000),
		costMicros: Int,
		tokens: z.number().int().min(0).max(100000000),
		jsonValid: z.boolean(),
		qualityBps: z.number().int().min(0).max(10000),
	})
	.strict();
const TelemetryCase = z
	.object({
		eventId: Ref,
		captureDigest: Digest,
		outputDigest: Digest,
		status: z.enum(['success', 'failed']),
		metrics: Metric,
	})
	.strict();
export const TelemetrySchema = z
	.object({
		telemetryRef: Ref,
		scope: TopologyScopeSchema,
		activeRevisionDigest: Digest,
		windowStartMs: Time,
		windowEndMs: Time,
		observedExecutions: z.number().int().min(1000).max(1000000000),
		traceDigest: Digest,
		graph: TopologyGraphSchema,
		cases: z.array(TelemetryCase).length(TOPOLOGY_SAMPLE_SIZE),
		hotspots: z
			.array(
				z
					.object({
						nodeId: Ref,
						traceSpanCount: z.number().int().min(1).max(1000000000),
						p95Ms: z.number().int().min(0).max(3600000),
						failures: z.number().int().min(0).max(1000000000),
						costMicros: z.string().regex(/^(0|[1-9][0-9]{0,20})$/),
					})
					.strict(),
			)
			.min(1)
			.max(100),
	})
	.strict();
export type TopologyTelemetry = z.infer<typeof TelemetrySchema>;
const Change = z.discriminatedUnion('kind', [
	z
		.object({
			kind: z.literal('parallelize_branches'),
			from: Ref,
			to: Ref,
			independenceEvidenceDigest: Digest,
		})
		.strict(),
	z
		.object({
			kind: z.literal('batch_requests'),
			nodeId: Ref,
			batchSize: z.number().int().min(2).max(10000),
		})
		.strict(),
	z
		.object({
			kind: z.literal('prefix_cache'),
			nodeId: Ref,
			ttlSeconds: z.number().int().min(1).max(86400),
			scope: z.literal('tenant-workflow'),
		})
		.strict(),
	z
		.object({
			kind: z.literal('llm_to_slm_downgrade'),
			nodeId: Ref,
			modelRef: Ref,
			modelApprovalDigest: Digest,
		})
		.strict(),
]);
export const CandidateSchema = z
	.object({
		proposalRef: Ref,
		scope: TopologyScopeSchema,
		operationRef: Digest,
		telemetryDigest: Digest,
		baselineRevisionDigest: Digest,
		candidateRevisionDigest: Digest,
		canonicalRevisionId: Ref,
		canonicalManifestDigest: Digest,
		canonicalPolicyEvidenceDigest: Digest,
		graph: TopologyGraphSchema,
		changes: z.array(Change).min(1).max(100),
		optimizerModelRef: Ref,
		policyReasonDigest: Digest,
	})
	.strict();
export type TopologyCandidate = z.infer<typeof CandidateSchema>;
export const ShadowQueueSchema = z
	.object({
		scope: TopologyScopeSchema,
		operationRef: Digest,
		baselineRevisionDigest: Digest,
		candidateRevisionDigest: Digest,
		cohortDigest: Digest,
		snapshotDigest: Digest,
		runId: Ref,
		status: z.literal('queued'),
	})
	.strict();
export type TopologyShadowQueue = z.infer<typeof ShadowQueueSchema>;
/** This is the existing canonical F46 signed case wire contract, not a new
 * shadow runtime or a parallel persistence system. Keep the exact material
 * and operation-id ordering synchronized with r03-f46-shadow-evidence.ts. */
export const F46ReceiptSchema = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		baselineRevision: Ref,
		candidateRevision: Ref,
		runId: Ref,
		eventId: Ref,
		captureDigest: Digest,
		operationId: Digest,
		signerKeyId: Ref,
		outputDigest: Digest,
		metrics: Metric,
		policy: z.literal('deny-external-writes'),
		credentials: z.literal('stub-only'),
		externalWrites: z.number().int().min(0).max(1000000),
		blockedWrites: z.number().int().min(0).max(1000000),
	})
	.strict();
export type F46Receipt = z.infer<typeof F46ReceiptSchema>;
const F46Case = z
	.object({ receipt: F46ReceiptSchema, signature: z.string().regex(/^[a-f0-9]{128}$/) })
	.strict();
export const CompletedShadowSchema = z
	.object({
		scope: TopologyScopeSchema,
		runId: Ref,
		baselineRevisionDigest: Digest,
		candidateRevisionDigest: Digest,
		cohortDigest: Digest,
		snapshotDigest: Digest,
		status: z.literal('complete'),
		nativeEvidenceDigest: Digest,
		nativePromotionEligible: z.boolean(),
		cases: z.array(F46Case).length(TOPOLOGY_SAMPLE_SIZE),
	})
	.strict();
export type CompletedTopologyShadow = z.infer<typeof CompletedShadowSchema>;
export const TopologyShadowResultSchema = z.discriminatedUnion('status', [
	z.object({ status: z.literal('pending'), runId: Ref }).strict(),
	CompletedShadowSchema,
]);
export const PreviewReceiptSchema = z
	.object({
		scope: TopologyScopeSchema,
		operationRef: Digest,
		baselineRevisionDigest: Digest,
		candidateRevisionDigest: Digest,
		shadowEvidenceDigest: Digest,
		previewId: Ref,
		status: z.enum(['queued', 'preview_open']),
		repository: z
			.string()
			.regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/)
			.nullable(),
		pullNumber: z.number().int().positive().nullable(),
		pullUrl: z.string().url().nullable(),
		headCommit: z
			.string()
			.regex(/^[a-f0-9]{40}$/)
			.nullable(),
	})
	.strict();
export type TopologyPreviewReceipt = z.infer<typeof PreviewReceiptSchema>;
export class TopologyEvidenceError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'TopologyEvidenceError';
	}
}
const bad = (s: string) => new TopologyEvidenceError(s);
const same = (a: unknown, b: unknown) => topologyDigest(a) === topologyDigest(b);
export const topologyDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
const sha = (v: string) => createHash('sha256').update(v, 'utf8').digest('hex');
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const sorted = <T extends { id: string }>(a: T[]) => [...a].sort((x, y) => cmp(x.id, y.id));
const edgeKey = (e: { from: string; to: string }) => JSON.stringify([e.from, e.to]);
type GraphModel = {
	nodes: Map<string, Node>;
	edges: Set<string>;
	ancestors: Map<string, Set<string>>;
	order: string[];
};
export function validateTopologyGraph(graph: TopologyGraph): GraphModel {
	const g = TopologyGraphSchema.parse(graph),
		nodes = new Map(g.nodes.map((n) => [n.id, n]));
	if (nodes.size !== g.nodes.length) throw bad('Duplicate workflow node.');
	for (const n of nodes.values()) {
		if (
			(n.cacheTtlSeconds === 0 && n.cacheScope !== 'none') ||
			(n.cacheTtlSeconds > 0 && n.cacheScope !== 'tenant-workflow')
		)
			throw bad('Unbound cache scope.');
	}
	const edges = new Set<string>(),
		degree = new Map(g.nodes.map((n) => [n.id, 0])),
		parents = new Map(g.nodes.map((n) => [n.id, [] as string[]])),
		children = new Map(g.nodes.map((n) => [n.id, [] as string[]]));
	for (const e of g.edges) {
		const k = edgeKey(e);
		if (edges.has(k) || !nodes.has(e.from) || !nodes.has(e.to) || e.from === e.to)
			throw bad('Invalid workflow edge.');
		edges.add(k);
		degree.set(e.to, (degree.get(e.to) ?? 0) + 1);
		parents.get(e.to)?.push(e.from);
		children.get(e.from)?.push(e.to);
	}
	const ready = [...nodes.keys()].filter((id) => degree.get(id) === 0).sort(cmp),
		order: string[] = [],
		ancestors = new Map<string, Set<string>>();
	while (ready.length) {
		const id = ready.shift();
		if (id === undefined) break;
		order.push(id);
		const set = new Set<string>();
		for (const p of parents.get(id) ?? []) {
			set.add(p);
			for (const a of ancestors.get(p) ?? []) set.add(a);
		}
		ancestors.set(id, set);
		for (const next of children.get(id) ?? []) {
			const d = (degree.get(next) ?? 0) - 1;
			degree.set(next, d);
			if (d === 0) {
				ready.push(next);
				ready.sort(cmp);
			}
		}
	}
	if (order.length !== nodes.size) throw bad('Workflow topology contains a cycle.');
	return { nodes, edges, ancestors, order };
}
export function telemetryCohortDigest(t: TopologyTelemetry) {
	return topologyDigest(
		[...t.cases].sort((a, b) => cmp(a.eventId, b.eventId)).map((c) => [c.eventId, c.captureDigest]),
	);
}
export function validateTopologyTelemetry(raw: unknown, expected: TopologyScope, now = Date.now()) {
	const t = TelemetrySchema.parse(raw),
		graph = validateTopologyGraph(t.graph),
		ids = new Set(t.cases.map((c) => c.eventId));
	if (
		!same(t.scope, expected) ||
		t.activeRevisionDigest !== t.graph.revisionDigest ||
		ids.size !== TOPOLOGY_SAMPLE_SIZE ||
		t.windowEndMs - t.windowStartMs !== 30 * 86400000 ||
		t.windowEndMs > now + 60000 ||
		now - t.windowEndMs > 86400000
	)
		throw bad('R07 telemetry scope, 30-day observation or cohort invalid.');
	if (
		new Set(t.hotspots.map((h) => h.nodeId)).size !== t.hotspots.length ||
		t.hotspots.some((h) => !graph.nodes.has(h.nodeId) || h.failures > h.traceSpanCount)
	)
		throw bad('Invalid R07 trace hotspot inventory.');
	return t;
}
function validateNodeChangeProof(
	a: Node,
	b: Node,
	c: Exclude<TopologyCandidate['changes'][number], { kind: 'parallelize_branches' }>,
) {
	switch (c.kind) {
		case 'batch_requests':
			if (b.batchSize !== c.batchSize || b.batchSize <= a.batchSize)
				throw bad('Batch change proof mismatch.');
			break;
		case 'prefix_cache':
			if (
				b.cacheTtlSeconds !== c.ttlSeconds ||
				b.cacheScope !== c.scope ||
				(a.cacheTtlSeconds === b.cacheTtlSeconds && a.cacheScope === b.cacheScope)
			)
				throw bad('Cache change proof mismatch.');
			break;
		case 'llm_to_slm_downgrade':
			if (a.modelRef === null || a.modelRef === b.modelRef || b.modelRef !== c.modelRef)
				throw bad('Model change proof mismatch.');
			break;
	}
}
function safeNodeChange(
	a: Node,
	b: Node,
	changes: TopologyCandidate['changes'],
	allowed: readonly TopologyKind[],
) {
	if (
		a.id !== b.id ||
		a.nodeType !== b.nodeType ||
		a.effect !== b.effect ||
		a.credentialScopeDigest !== b.credentialScopeDigest
	)
		throw bad('Node operation, effect or credential scope changed.');
	if (a.effect === 'write') {
		if (!same(a, b) || changes.length) throw bad('Write-effect node modification prohibited.');
		return;
	}
	const kinds = new Set<string>();
	for (const c of changes) {
		if (c.kind === 'parallelize_branches' || kinds.has(c.kind) || !allowed.includes(c.kind))
			throw bad('Duplicate or unapproved optimization.');
		kinds.add(c.kind);
		validateNodeChangeProof(a, b, c);
	}
	if (
		(a.batchSize !== b.batchSize) !== kinds.has('batch_requests') ||
		(a.cacheTtlSeconds !== b.cacheTtlSeconds || a.cacheScope !== b.cacheScope) !==
			kinds.has('prefix_cache') ||
		(a.modelRef !== b.modelRef) !== kinds.has('llm_to_slm_downgrade') ||
		(a.configDigest !== b.configDigest) !== kinds.size > 0
	)
		throw bad('Unexplained node configuration change.');
}
function validateTopologyEdges(
	a: GraphModel,
	b: GraphModel,
	changes: TopologyCandidate['changes'],
	allowed: readonly TopologyKind[],
) {
	const removed = new Set([...a.edges].filter((x) => !b.edges.has(x)));
	if ([...b.edges].some((x) => !a.edges.has(x))) throw bad('Arbitrary new dependency prohibited.');
	for (const c of changes) {
		if (c.kind !== 'parallelize_branches') continue;
		const k = edgeKey(c),
			from = a.nodes.get(c.from),
			to = a.nodes.get(c.to);
		if (
			!allowed.includes(c.kind) ||
			!removed.delete(k) ||
			!from ||
			!to ||
			from.effect === 'write' ||
			to.effect === 'write'
		)
			throw bad('Parallelization lacks an actual safe dependency change.');
	}
	if (removed.size) throw bad('Unexplained removed dependency.');
	for (const n of a.nodes.values())
		if (
			n.effect === 'write' &&
			!same(
				[...(a.ancestors.get(n.id) ?? [])].sort(cmp),
				[...(b.ancestors.get(n.id) ?? [])].sort(cmp),
			)
		)
			throw bad('Write-effect causal ancestry changed.');
}
export function validateTopologyCandidate(
	raw: unknown,
	telemetry: TopologyTelemetry,
	operationRef: string,
	allowed: readonly TopologyKind[],
) {
	const c = CandidateSchema.parse(raw),
		a = validateTopologyGraph(telemetry.graph),
		b = validateTopologyGraph(c.graph);
	if (
		!same(c.scope, telemetry.scope) ||
		c.operationRef !== operationRef ||
		c.telemetryDigest !== topologyDigest(telemetry) ||
		c.baselineRevisionDigest !== telemetry.activeRevisionDigest ||
		c.candidateRevisionDigest !== c.graph.revisionDigest ||
		c.candidateRevisionDigest === c.baselineRevisionDigest ||
		!same([...a.nodes.keys()].sort(cmp), [...b.nodes.keys()].sort(cmp))
	)
		throw bad('R38/F05 candidate identity invalid.');
	for (const change of c.changes) {
		if (change.kind !== 'parallelize_branches' && !a.nodes.has(change.nodeId))
			throw bad('Unknown optimization node.');
	}
	for (const n of sorted(telemetry.graph.nodes)) {
		const candidate = b.nodes.get(n.id);
		if (!candidate) throw bad('Missing candidate node.');
		safeNodeChange(
			n,
			candidate,
			c.changes.filter((x) => x.kind !== 'parallelize_branches' && x.nodeId === n.id),
			allowed,
		);
	}
	validateTopologyEdges(a, b, c.changes, allowed);
	return c;
}
function f46Binding(r: F46Receipt) {
	return [
		r.tenantId,
		r.workflowId,
		r.baselineRevision,
		r.candidateRevision,
		r.runId,
		r.eventId,
		r.captureDigest,
		r.operationId,
	];
}
function f46Material(r: F46Receipt) {
	return Buffer.from(
		JSON.stringify([
			'nrj8n-f46-receipt-v1',
			...f46Binding(r),
			r.signerKeyId,
			r.outputDigest,
			r.metrics.latencyMs,
			r.metrics.costMicros,
			r.metrics.tokens,
			r.metrics.jsonValid,
			r.metrics.qualityBps,
			r.policy,
			r.credentials,
			r.externalWrites,
			r.blockedWrites,
		]),
		'utf8',
	);
}
export const f78F46OperationId = (
	r: Omit<
		F46Receipt,
		| 'operationId'
		| 'signerKeyId'
		| 'outputDigest'
		| 'metrics'
		| 'policy'
		| 'credentials'
		| 'externalWrites'
		| 'blockedWrites'
	>,
) =>
	sha(
		JSON.stringify([
			'nrj8n-f46-case-v1',
			r.tenantId,
			r.workflowId,
			r.baselineRevision,
			r.candidateRevision,
			r.runId,
			r.eventId,
			r.captureDigest,
		]),
	);
export function signF78F46Fixture(r: F46Receipt, key: KeyObject) {
	F46ReceiptSchema.parse(r);
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw bad('Invalid case signer.');
	return sign(null, f46Material(r), key).toString('hex');
}
export function validateShadowQueue(
	raw: unknown,
	t: TopologyTelemetry,
	c: TopologyCandidate,
	operationRef: string,
) {
	const q = ShadowQueueSchema.parse(raw);
	if (
		!same(q.scope, t.scope) ||
		q.operationRef !== operationRef ||
		q.baselineRevisionDigest !== c.baselineRevisionDigest ||
		q.candidateRevisionDigest !== c.candidateRevisionDigest ||
		q.cohortDigest !== telemetryCohortDigest(t)
	)
		throw bad('F46 queued different workflow revision or cohort.');
	return q;
}
function validateCase(
	r: F46Receipt,
	signature: string,
	t: TopologyTelemetry,
	q: TopologyShadowQueue,
	key: KeyObject | undefined,
) {
	if (
		!key ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		r.tenantId !== t.scope.tenantId ||
		r.workflowId !== t.scope.workflowId ||
		r.baselineRevision !== q.baselineRevisionDigest ||
		r.candidateRevision !== q.candidateRevisionDigest ||
		r.runId !== q.runId ||
		r.operationId !== f78F46OperationId(r) ||
		!verify(null, f46Material(r), key, Buffer.from(signature, 'hex'))
	)
		throw bad('F46 case signature or exact revision binding invalid.');
}
export function evaluateTopologyShadow(
	raw: unknown,
	t: TopologyTelemetry,
	q: TopologyShadowQueue,
	keyFor: (id: string) => KeyObject | undefined,
) {
	const e = CompletedShadowSchema.parse(raw);
	if (
		!same(e.scope, q.scope) ||
		e.runId !== q.runId ||
		e.baselineRevisionDigest !== q.baselineRevisionDigest ||
		e.candidateRevisionDigest !== q.candidateRevisionDigest ||
		e.cohortDigest !== q.cohortDigest ||
		e.snapshotDigest !== q.snapshotDigest
	)
		throw bad('F46 native run identity mismatch.');
	const baselineById = new Map(t.cases.map((c) => [c.eventId, c])),
		seen = new Set<string>(),
		receiptDigests: Array<[string, string]> = [],
		pairs: MeasuredTopologyPair[] = [];
	for (const signed of e.cases) {
		const r = signed.receipt,
			b = baselineById.get(r.eventId);
		if (!b || seen.has(r.eventId) || b.captureDigest !== r.captureDigest)
			throw bad('Missing, repeated or changed shadow capture.');
		seen.add(r.eventId);
		validateCase(r, signed.signature, t, q, keyFor(r.signerKeyId));
		receiptDigests.push([r.eventId, topologyDigest(signed)]);
		pairs.push({
			eventId: r.eventId,
			baselineCostMicros: b.metrics.costMicros,
			candidateCostMicros: r.metrics.costMicros,
			baselineLatencyMs: b.metrics.latencyMs,
			candidateLatencyMs: r.metrics.latencyMs,
			outputParity: b.outputDigest === r.outputDigest,
			baselineSuccess: b.status === 'success',
			baselineJsonValid: b.metrics.jsonValid,
			candidateJsonValid: r.metrics.jsonValid,
			baselineQualityBps: b.metrics.qualityBps,
			candidateQualityBps: r.metrics.qualityBps,
			externalWrites: r.externalWrites,
			blockedWrites: r.blockedWrites,
		});
	}
	const nativeDigest = sha(JSON.stringify(receiptDigests.sort((a, b) => cmp(a[0], b[0]))));
	if (seen.size !== TOPOLOGY_SAMPLE_SIZE || nativeDigest !== e.nativeEvidenceDigest)
		throw bad('F46 finalized evidence digest mismatch.');
	return {
		...summarizeTopologyPairs(pairs, t.observedExecutions, e.nativePromotionEligible),
		nativeEvidenceDigest: nativeDigest,
		evidenceDigest: topologyDigest({
			nativeDigest,
			telemetryDigest: topologyDigest(t),
			baselineRevision: q.baselineRevisionDigest,
			candidateRevision: q.candidateRevisionDigest,
		}),
	};
}
export function validateTopologyPreview(
	raw: unknown,
	q: TopologyShadowQueue,
	summary: ReturnType<typeof evaluateTopologyShadow>,
	operationRef: string,
) {
	const p = PreviewReceiptSchema.parse(raw);
	if (
		!summary.passes ||
		!same(p.scope, q.scope) ||
		p.operationRef !== operationRef ||
		p.baselineRevisionDigest !== q.baselineRevisionDigest ||
		p.candidateRevisionDigest !== q.candidateRevisionDigest ||
		p.shadowEvidenceDigest !== summary.evidenceDigest
	)
		throw bad('F53 preview exact evidence binding invalid.');
	if (p.status === 'queued') {
		if (
			p.repository !== null ||
			p.pullNumber !== null ||
			p.pullUrl !== null ||
			p.headCommit !== null
		)
			throw bad('Unconfirmed Git preview must not claim a pull request.');
	} else {
		if (!p.repository || p.pullNumber === null || !p.pullUrl || !p.headCommit)
			throw bad('Native Git preview receipt missing.');
		const url = new URL(p.pullUrl);
		if (
			url.origin !== 'https://github.com' ||
			url.pathname !== '/' + p.repository + '/pull/' + p.pullNumber ||
			url.username ||
			url.password ||
			url.hash ||
			url.search
		)
			throw bad('Invalid native GitHub pull request proof.');
	}
	return p;
}
export const TopologyProfileSchema = z
	.object({
		profileRef: Ref,
		allowedKinds: KindList,
		gitProfileRef: Ref,
		gitRepository: z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/),
		optimizerModelRef: Ref,
	})
	.strict();
export type TopologyProfile = z.infer<typeof TopologyProfileSchema>;
