import { createHash, verify, type KeyObject } from 'node:crypto';

export type UsageSource = 'execution-engine' | 'r38-ai' | 'connector' | 'storage';
export type UnitKind = 'exec' | 'tokens' | 'api_call' | 'bytes';
export type SafeAttribute = string | number | boolean;
export interface UsageEvidence {
	tenantId: string;
	source: UsageSource;
	eventId: string;
	workflowId: string;
	executionId: string;
	traceId: string;
	spanId: string;
	spanName: string;
	severity: 'info' | 'warn' | 'error' | 'critical';
	unitKind: UnitKind;
	units: number;
	billable: boolean;
	startedAtMs: number;
	endedAtMs: number;
	errorCode: string | null;
	attributes: Record<string, SafeAttribute>;
}
export interface SignedUsageEvidence {
	evidence: UsageEvidence;
	keyId: string;
	signatureHex: string;
}
export interface UsageExportReceipt {
	tenantId: string;
	eventId: string;
	eventDigest: string;
	eventKey: string;
	receiptId: string;
	accepted: true;
	observedAtMs: number;
}
const uid = (v: string) => typeof v === 'string' && /^[a-zA-Z0-9_.:/-]{1,128}$/.test(v);
const int = (v: number, min: number, max: number) =>
	Number.isSafeInteger(v) && v >= min && v <= max;
const kind: Record<UsageSource, UnitKind> = {
	'execution-engine': 'exec',
	'r38-ai': 'tokens',
	connector: 'api_call',
	storage: 'bytes',
};
const spans: Record<UsageSource, readonly string[]> = {
	'execution-engine': ['workflow.execute', 'workflow.node', 'workflow.retry'],
	'r38-ai': ['llm.invoke', 'llm.tokens', 'llm.guardrail'],
	connector: ['connector.call', 'connector.retry'],
	storage: ['storage.read', 'storage.write'],
};
function validateAttribute(key: string, value: SafeAttribute) {
	switch (key) {
		case 'attempt':
			if (typeof value !== 'number' || !int(value, 0, 1000))
				throw new Error('Invalid telemetry attempt.');
			break;
		case 'queueWaitMs':
			if (typeof value !== 'number' || !int(value, 0, 86_400_000))
				throw new Error('Invalid telemetry queue wait.');
			break;
		case 'httpStatus':
			if (typeof value !== 'number' || !int(value, 100, 599))
				throw new Error('Invalid telemetry HTTP status.');
			break;
		case 'cacheHit':
		case 'retry':
			if (typeof value !== 'boolean') throw new Error('Invalid telemetry flag.');
			break;
		case 'cachedTokens':
			if (typeof value !== 'number' || !int(value, 0, 1_000_000_000))
				throw new Error('Invalid cached tokens.');
			break;
		case 'modelRevisionDigest':
			if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value))
				throw new Error('Invalid model digest.');
			break;
		case 'connector':
			if (
				typeof value !== 'string' ||
				!['stripe', 'salesforce', 'gmail', 'openai', 'custom', 'internal'].includes(value)
			)
				throw new Error('Invalid connector attribute.');
			break;
		default:
			throw new Error('Telemetry attribute not allowlisted.');
	}
}
function normalizedAttributes(input: Record<string, SafeAttribute>) {
	if (
		!input ||
		typeof input !== 'object' ||
		Array.isArray(input) ||
		(Object.getPrototypeOf(input) !== Object.prototype && Object.getPrototypeOf(input) !== null)
	)
		throw new Error('Invalid telemetry attributes.');
	const entries = Object.entries(input).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
	if (entries.length > 12) throw new Error('Telemetry attribute count invalid.');
	for (const [key, value] of entries) validateAttribute(key, value);
	return Object.fromEntries(entries);
}
export function normalizeUsage(e: UsageEvidence): UsageEvidence {
	if (
		!e ||
		![e.tenantId, e.eventId, e.workflowId, e.executionId, e.spanName].every(uid) ||
		!Object.hasOwn(kind, e.source) ||
		e.unitKind !== kind[e.source] ||
		!spans[e.source].includes(e.spanName) ||
		!/^[a-f0-9]{32}$/.test(e.traceId) ||
		/^0+$/.test(e.traceId) ||
		!/^[a-f0-9]{16}$/.test(e.spanId) ||
		/^0+$/.test(e.spanId) ||
		!['info', 'warn', 'error', 'critical'].includes(e.severity) ||
		!int(e.units, 0, 1_000_000_000_000) ||
		typeof e.billable !== 'boolean' ||
		(e.billable && e.units === 0) ||
		!int(e.startedAtMs, 1, Number.MAX_SAFE_INTEGER) ||
		!int(e.endedAtMs, e.startedAtMs, Number.MAX_SAFE_INTEGER) ||
		e.endedAtMs - e.startedAtMs > 30 * 86400 * 1000 ||
		(e.errorCode !== null && !/^[A-Z0-9_.-]{1,64}$/.test(e.errorCode)) ||
		(['error', 'critical'].includes(e.severity) && e.errorCode === null)
	)
		throw new Error('Invalid authoritative usage evidence.');
	const attributes = normalizedAttributes(e.attributes);
	if (
		typeof attributes.cachedTokens === 'number' &&
		(e.unitKind !== 'tokens' || attributes.cachedTokens > e.units)
	)
		throw new Error('Cached token count exceeds observed total.');
	return {
		tenantId: e.tenantId,
		source: e.source,
		eventId: e.eventId,
		workflowId: e.workflowId,
		executionId: e.executionId,
		traceId: e.traceId,
		spanId: e.spanId,
		spanName: e.spanName,
		severity: e.severity,
		unitKind: e.unitKind,
		units: e.units,
		billable: e.billable,
		startedAtMs: e.startedAtMs,
		endedAtMs: e.endedAtMs,
		errorCode: e.errorCode,
		attributes,
	};
}
export function usageSigningBytes(e: UsageEvidence) {
	return Buffer.from(JSON.stringify(['nrj8n-f11-usage-v1', normalizeUsage(e)]), 'utf8');
}
export function verifyStoredUsageEvidence(
	signed: SignedUsageEvidence,
	key: KeyObject,
	expected: { tenantId: string; source: UsageSource; eventId: string },
	now: number,
) {
	const e = normalizeUsage(signed.evidence);
	if (
		!uid(signed.keyId) ||
		key.asymmetricKeyType !== 'ed25519' ||
		!/^[a-f0-9]{128}$/.test(signed.signatureHex) ||
		e.tenantId !== expected.tenantId ||
		e.source !== expected.source ||
		e.eventId !== expected.eventId ||
		!int(now, 1, Number.MAX_SAFE_INTEGER) ||
		e.endedAtMs > now
	)
		throw new Error('Usage receipt scope or freshness invalid.');
	const bytes = usageSigningBytes(e);
	if (!verify(null, bytes, key, Buffer.from(signed.signatureHex, 'hex')))
		throw new Error('Usage signature invalid.');
	return {
		event: e,
		eventDigest: createHash('sha256').update(bytes).digest('hex'),
		usageDay: new Date(e.endedAtMs).toISOString().slice(0, 10),
		durationMs: e.endedAtMs - e.startedAtMs,
	};
}
export function verifyUsageEvidence(
	signed: SignedUsageEvidence,
	key: KeyObject,
	expected: { tenantId: string; source: UsageSource; eventId: string },
	now: number,
) {
	const verified = verifyStoredUsageEvidence(signed, key, expected, now);
	if (now - verified.event.endedAtMs > 90 * 86400 * 1000)
		throw new Error('Usage receipt freshness invalid.');
	return verified;
}
export interface UsageSamplingPolicy {
	headPermille: number;
	highLatencyMs: number;
	highUnits: Record<UnitKind, number>;
}
/** Retain every usage fact regardless of directive. Collector owns whole-trace
 * buffering and tail promotion; a tail candidate is not a dropped span. */
export function usageSamplingDirective(evidence: UsageEvidence, policy: UsageSamplingPolicy) {
	const event = normalizeUsage(evidence);
	if (
		!int(policy.headPermille, 0, 1000) ||
		!int(policy.highLatencyMs, 1, 30 * 86400 * 1000) ||
		Object.keys(policy.highUnits).length !== 4 ||
		!(['exec', 'tokens', 'api_call', 'bytes'] as const).every((kind) =>
			int(policy.highUnits[kind], 1, 1000000000000),
		)
	)
		throw new Error('Invalid usage sampling policy.');
	const reason =
		event.severity === 'error' || event.severity === 'critical'
			? 'error'
			: event.endedAtMs - event.startedAtMs >= policy.highLatencyMs
				? 'latency'
				: event.units >= policy.highUnits[event.unitKind] && event.billable
					? 'usage_anomaly'
					: Number.parseInt(event.traceId.slice(0, 8), 16) % 1000 < policy.headPermille
						? 'head_sample'
						: 'tail_pending';
	return {
		traceId: event.traceId,
		decision: reason === 'tail_pending' ? 'tail_candidate' : 'keep',
		reason,
		headPermille: policy.headPermille,
	} as const;
}
export function verifyUsageExport(
	expected: { tenantId: string; eventId: string; eventDigest: string; eventKey: string },
	receipt: UsageExportReceipt,
	now: number,
) {
	if (
		!receipt ||
		receipt.tenantId !== expected.tenantId ||
		receipt.eventId !== expected.eventId ||
		receipt.eventDigest !== expected.eventDigest ||
		receipt.eventKey !== expected.eventKey ||
		!uid(receipt.receiptId) ||
		!Object.is(receipt.accepted, true) ||
		!int(receipt.observedAtMs, 1, now) ||
		now - receipt.observedAtMs > 7 * 86400 * 1000
	)
		throw new Error('Invalid usage export receipt.');
	return { receiptId: receipt.receiptId, observedAtMs: receipt.observedAtMs };
}
