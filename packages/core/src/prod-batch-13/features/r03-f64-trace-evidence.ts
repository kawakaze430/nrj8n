import { createHash, verify, type KeyObject } from 'node:crypto';

export type TraceService = 'r03_worker' | 'r38_llm' | 'downstream_api' | 'r07_collector';
export type CostKind = 'compute' | 'llm' | 'api' | 'storage';
export interface TraceSpanEvidence {
	spanId: string;
	parentSpanId: string | null;
	traceId: string;
	nodeId: string;
	service: TraceService;
	startedAtMs: number;
	endedAtMs: number;
	status: 'ok' | 'error' | 'unset';
}
export interface TraceCostEvidence {
	source: 'execution-engine' | 'r38-ai' | 'connector' | 'storage';
	eventId: string;
	eventDigest: string;
	spanId: string;
	kind: CostKind;
	costMicros: string;
}
export interface TraceBatchEvidence {
	tenantId: string;
	workflowId: string;
	executionId: string;
	departmentId: string;
	traceId: string;
	rootSpanId: string;
	upstreamParentId: string | null;
	revision: number;
	expectedSpanIds: string[];
	spans: TraceSpanEvidence[];
	costs: TraceCostEvidence[];
}
export interface SignedTraceBatch {
	evidence: TraceBatchEvidence;
	keyId: string;
	signatureHex: string;
}
export type VerifiedCostEvidence = TraceCostEvidence & {
	tenantId: string;
	traceId: string;
	executionId: string;
	currency: 'USD';
	verified: true;
};
const uid = (v: unknown): v is string =>
	typeof v === 'string' && /^[a-zA-Z0-9_.:/-]{1,128}$/.test(v);
const traceId = (v: unknown): v is string =>
	typeof v === 'string' && /^[a-f0-9]{32}$/.test(v) && !/^0+$/.test(v);
const spanId = (v: unknown): v is string =>
	typeof v === 'string' && /^[a-f0-9]{16}$/.test(v) && !/^0+$/.test(v);
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const int = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
function exactKeys(value: unknown, keys: readonly string[]) {
	return (
		!!value &&
		typeof value === 'object' &&
		!Array.isArray(value) &&
		Object.keys(value).sort().join(',') === [...keys].sort().join(',')
	);
}
export function parseTraceparent(header: unknown) {
	if (typeof header !== 'string' || header.length !== 55) return null;
	const match = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/.exec(header);
	if (!match || !traceId(match[1]) || !spanId(match[2])) return null;
	return {
		traceId: match[1],
		parentSpanId: match[2],
		traceFlags: Number.parseInt(match[3], 16),
		sampled: (Number.parseInt(match[3], 16) & 1) === 1,
	};
}
export function formatTraceparent(trace: string, parent: string, flags: number) {
	if (!traceId(trace) || !spanId(parent) || !int(flags, 0, 255))
		throw new Error('Invalid trace context.');
	return '00-' + trace + '-' + parent + '-' + flags.toString(16).padStart(2, '0');
}
function normalizeSpan(span: TraceSpanEvidence, trace: string) {
	if (
		!exactKeys(span, [
			'spanId',
			'parentSpanId',
			'traceId',
			'nodeId',
			'service',
			'startedAtMs',
			'endedAtMs',
			'status',
		]) ||
		!spanId(span.spanId) ||
		(span.parentSpanId !== null && !spanId(span.parentSpanId)) ||
		span.parentSpanId === span.spanId ||
		span.traceId !== trace ||
		!uid(span.nodeId) ||
		!['r03_worker', 'r38_llm', 'downstream_api', 'r07_collector'].includes(span.service) ||
		!int(span.startedAtMs, 1, Number.MAX_SAFE_INTEGER) ||
		!int(span.endedAtMs, span.startedAtMs, Number.MAX_SAFE_INTEGER) ||
		span.endedAtMs - span.startedAtMs > 7 * 86400 * 1000 ||
		!['ok', 'error', 'unset'].includes(span.status)
	)
		throw new Error('Invalid signed trace span.');
	return {
		spanId: span.spanId,
		parentSpanId: span.parentSpanId,
		traceId: span.traceId,
		nodeId: span.nodeId,
		service: span.service,
		startedAtMs: span.startedAtMs,
		endedAtMs: span.endedAtMs,
		status: span.status,
	};
}
function normalizeCost(cost: TraceCostEvidence, observed: Set<string>) {
	if (
		!exactKeys(cost, ['source', 'eventId', 'eventDigest', 'spanId', 'kind', 'costMicros']) ||
		!['execution-engine', 'r38-ai', 'connector', 'storage'].includes(cost.source) ||
		!uid(cost.eventId) ||
		!digest(cost.eventDigest) ||
		!spanId(cost.spanId) ||
		!observed.has(cost.spanId) ||
		!['compute', 'llm', 'api', 'storage'].includes(cost.kind) ||
		typeof cost.costMicros !== 'string' ||
		!/^(0|[1-9][0-9]{0,15})$/.test(cost.costMicros) ||
		BigInt(cost.costMicros) > 1_000_000_000_000_000n
	)
		throw new Error('Invalid canonical F11 cost reference.');
	return {
		source: cost.source,
		eventId: cost.eventId,
		eventDigest: cost.eventDigest,
		spanId: cost.spanId,
		kind: cost.kind,
		costMicros: cost.costMicros,
	};
}
export function normalizeTraceBatch(batch: TraceBatchEvidence): TraceBatchEvidence {
	if (
		!exactKeys(batch, [
			'tenantId',
			'workflowId',
			'executionId',
			'departmentId',
			'traceId',
			'rootSpanId',
			'upstreamParentId',
			'revision',
			'expectedSpanIds',
			'spans',
			'costs',
		]) ||
		![batch.tenantId, batch.workflowId, batch.executionId, batch.departmentId].every(uid) ||
		!traceId(batch.traceId) ||
		!spanId(batch.rootSpanId) ||
		(batch.upstreamParentId !== null && !spanId(batch.upstreamParentId)) ||
		batch.upstreamParentId === batch.rootSpanId ||
		!int(batch.revision, 1, 2_147_483_647) ||
		!Array.isArray(batch.expectedSpanIds) ||
		batch.expectedSpanIds.length < 1 ||
		batch.expectedSpanIds.length > 1000 ||
		!batch.expectedSpanIds.every(spanId) ||
		!Array.isArray(batch.spans) ||
		batch.spans.length > 1000 ||
		!Array.isArray(batch.costs) ||
		batch.costs.length > 2000
	)
		throw new Error('Invalid signed trace manifest.');
	const expected = new Set(batch.expectedSpanIds);
	if (
		expected.size !== batch.expectedSpanIds.length ||
		!expected.has(batch.rootSpanId) ||
		(batch.upstreamParentId !== null && expected.has(batch.upstreamParentId))
	)
		throw new Error('Invalid expected trace span identities.');
	const spans = batch.spans
		.map((s) => normalizeSpan(s, batch.traceId))
		.sort((a, b) => compare(a.spanId, b.spanId));
	const observed = new Set(spans.map((s) => s.spanId));
	if (observed.size !== spans.length || spans.some((s) => !expected.has(s.spanId)))
		throw new Error('Duplicate or unmanifested trace span.');
	const costs = batch.costs
		.map((c) => normalizeCost(c, observed))
		.sort((a, b) => compare(a.source + ':' + a.eventId, b.source + ':' + b.eventId));
	if (
		new Set(costs.map((c) => c.source + ':' + c.eventId)).size !== costs.length ||
		new Set(costs.map((c) => c.eventDigest)).size !== costs.length
	)
		throw new Error('Duplicate canonical cost event.');
	return {
		tenantId: batch.tenantId,
		workflowId: batch.workflowId,
		executionId: batch.executionId,
		departmentId: batch.departmentId,
		traceId: batch.traceId,
		rootSpanId: batch.rootSpanId,
		upstreamParentId: batch.upstreamParentId,
		revision: batch.revision,
		expectedSpanIds: [...expected].sort(compare),
		spans,
		costs,
	};
}
export function traceSigningBytes(batch: TraceBatchEvidence) {
	return Buffer.from(JSON.stringify(['nrj8n-f64-trace-v1', normalizeTraceBatch(batch)]), 'utf8');
}
export function verifySignedTrace(
	signed: SignedTraceBatch,
	key: KeyObject,
	expected: {
		tenantId: string;
		workflowId: string;
		executionId: string;
		departmentId: string;
		traceId: string;
		revision: number;
	},
	now: number,
) {
	if (
		!signed ||
		!uid(signed.keyId) ||
		typeof signed.signatureHex !== 'string' ||
		!/^[a-f0-9]{128}$/.test(signed.signatureHex) ||
		key.asymmetricKeyType !== 'ed25519'
	)
		throw new Error('Invalid trace signature format.');
	const batch = normalizeTraceBatch(signed.evidence);
	if (
		batch.tenantId !== expected.tenantId ||
		batch.workflowId !== expected.workflowId ||
		batch.executionId !== expected.executionId ||
		batch.departmentId !== expected.departmentId ||
		batch.traceId !== expected.traceId ||
		batch.revision !== expected.revision ||
		!int(now, 1, Number.MAX_SAFE_INTEGER) ||
		batch.spans.some((s) => s.endedAtMs > now + 5000 || now - s.startedAtMs > 90 * 86400 * 1000)
	)
		throw new Error('Trace scope, revision or freshness invalid.');
	const bytes = traceSigningBytes(batch);
	if (!verify(null, bytes, key, Buffer.from(signed.signatureHex, 'hex')))
		throw new Error('Trace evidence signature invalid.');
	return { batch, traceDigest: createHash('sha256').update(bytes).digest('hex') };
}
export function verifyCostReference(
	batch: TraceBatchEvidence,
	expected: TraceCostEvidence,
	actual: VerifiedCostEvidence,
) {
	if (
		!actual ||
		!Object.is(actual.verified, true) ||
		actual.currency !== 'USD' ||
		actual.tenantId !== batch.tenantId ||
		actual.traceId !== batch.traceId ||
		actual.executionId !== batch.executionId ||
		actual.source !== expected.source ||
		actual.eventId !== expected.eventId ||
		actual.eventDigest !== expected.eventDigest ||
		actual.spanId !== expected.spanId ||
		actual.kind !== expected.kind ||
		actual.costMicros !== expected.costMicros
	)
		throw new Error('F11 measured cost receipt not verified for this span.');
}
function connectedSpans(batch: TraceBatchEvidence) {
	const byId = new Map(batch.spans.map((s) => [s.spanId, s])),
		resolved = new Map<string, boolean>();
	const root = byId.get(batch.rootSpanId);
	resolved.set(batch.rootSpanId, !!root && root.parentSpanId === batch.upstreamParentId);
	for (const span of batch.spans) {
		let cursor: string | null = span.spanId;
		const path = new Set<string>();
		while (cursor !== null && !resolved.has(cursor) && !path.has(cursor)) {
			path.add(cursor);
			cursor = byId.get(cursor)?.parentSpanId ?? null;
		}
		const connected = cursor !== null && resolved.get(cursor) === true;
		for (const id of path) resolved.set(id, connected);
	}
	return new Set(batch.spans.filter((s) => resolved.get(s.spanId) === true).map((s) => s.spanId));
}
export function computeAttribution(batch: TraceBatchEvidence) {
	const normalized = normalizeTraceBatch(batch),
		connected = connectedSpans(normalized),
		observed = new Set(normalized.spans.map((s) => s.spanId));
	const costsBySpan = new Map<string, bigint>();
	let costMicros = 0n,
		llmCostMicros = 0n;
	for (const cost of normalized.costs) {
		const amount = BigInt(cost.costMicros);
		costMicros += amount;
		if (cost.kind === 'llm') llmCostMicros += amount;
		costsBySpan.set(cost.spanId, (costsBySpan.get(cost.spanId) ?? 0n) + amount);
	}
	const root = normalized.spans.find((s) => s.spanId === normalized.rootSpanId),
		nodeMetrics = new Map<
			string,
			{ observedWorkMs: number; spanCount: number; errorSpans: number; costMicros: bigint }
		>();
	let totalObservedWorkMs = 0;
	for (const span of normalized.spans) {
		const duration = span.endedAtMs - span.startedAtMs;
		totalObservedWorkMs += duration;
		const m = nodeMetrics.get(span.nodeId) ?? {
			observedWorkMs: 0,
			spanCount: 0,
			errorSpans: 0,
			costMicros: 0n,
		};
		m.observedWorkMs += duration;
		m.spanCount += 1;
		m.errorSpans += span.status === 'error' ? 1 : 0;
		m.costMicros += costsBySpan.get(span.spanId) ?? 0n;
		nodeMetrics.set(span.nodeId, m);
	}
	const nodes = [...nodeMetrics]
		.sort(([a], [b]) => compare(a, b))
		.map(([nodeId, m]) => ({
			nodeId,
			observedWorkMs: m.observedWorkMs,
			spanCount: m.spanCount,
			errorSpans: m.errorSpans,
			costMicros: m.costMicros.toString(),
		}));
	const slowest = [...normalized.spans].sort(
		(a, b) =>
			b.endedAtMs - b.startedAtMs - (a.endedAtMs - a.startedAtMs) || compare(a.spanId, b.spanId),
	)[0];
	return {
		expectedSpanCount: normalized.expectedSpanIds.length,
		observedSpanCount: normalized.spans.length,
		connectedSpanCount: connected.size,
		continuityBasisPoints: Math.floor((connected.size * 10000) / normalized.expectedSpanIds.length),
		missingSpanIds: normalized.expectedSpanIds.filter((id) => !observed.has(id)),
		disconnectedSpanIds: normalized.spans
			.filter((s) => !connected.has(s.spanId))
			.map((s) => s.spanId),
		// Parallel work duration is intentionally distinct from root wall clock.
		rootWallTimeMs: root && connected.has(root.spanId) ? root.endedAtMs - root.startedAtMs : null,
		totalObservedWorkMs,
		totalCostMicros: costMicros.toString(),
		llmCostMicros: llmCostMicros.toString(),
		slowestSpanId: slowest?.spanId ?? null,
		bottleneckNodeId: slowest?.nodeId ?? null,
		nodes,
	};
}
export function assertTraceRevision(previous: TraceBatchEvidence, next: TraceBatchEvidence) {
	const a = normalizeTraceBatch(previous),
		b = normalizeTraceBatch(next);
	if (
		a.tenantId !== b.tenantId ||
		a.workflowId !== b.workflowId ||
		a.executionId !== b.executionId ||
		a.departmentId !== b.departmentId ||
		a.traceId !== b.traceId ||
		a.rootSpanId !== b.rootSpanId ||
		a.upstreamParentId !== b.upstreamParentId ||
		b.revision !== a.revision + 1
	)
		throw new Error('Trace revision scope or sequence changed.');
	const expected = new Set(b.expectedSpanIds),
		spans = new Map(b.spans.map((s) => [s.spanId, s])),
		costs = new Map(b.costs.map((c) => [c.source + ':' + c.eventId, c]));
	if (
		a.expectedSpanIds.some((id) => !expected.has(id)) ||
		a.spans.some((s) => JSON.stringify(spans.get(s.spanId)) !== JSON.stringify(s)) ||
		a.costs.some((c) => JSON.stringify(costs.get(c.source + ':' + c.eventId)) !== JSON.stringify(c))
	)
		throw new Error('Prior verified trace evidence cannot be removed or changed.');
}
