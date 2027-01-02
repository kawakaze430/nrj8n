export interface BreakerLimits {
	maxSteps: number;
	maxDepth: number;
	maxWallClockMs: number;
	maxSpendMicros: number;
	maxTokens: number;
}
export interface BreakerCounters {
	steps: number;
	spentMicros: number;
	reservedMicros: number;
	usedTokens: number;
	reservedTokens: number;
}
export interface TenantBudgetCounters {
	spentMicros: number;
	reservedMicros: number;
	usedTokens: number;
	reservedTokens: number;
	limitMicros: number;
	limitTokens: number;
}
export interface StepQuote {
	tenantId: string;
	executionId: string;
	stepId: string;
	scopeDigest: string;
	depth: number;
	maxSpendMicros: number;
	maxTokens: number;
	maxDurationMs: number;
}
export interface StepReceipt {
	tenantId: string;
	executionId: string;
	stepId: string;
	admissionId: string;
	scopeDigest: string;
	receiptId: string;
	actualSpendMicros: number;
	actualTokens: number;
	finishedAtMs: number;
}
export interface HaltReceipt {
	tenantId: string;
	executionId: string;
	tripId: string;
	receiptId: string;
	engineStopped: true;
	stoppedAtMs: number;
	alertDelivered: boolean;
	alertReceiptId: string | null;
}
const int = (v: number, min: number, max: number) =>
	Number.isSafeInteger(v) && v >= min && v <= max;
const uid = (v: string) => typeof v === 'string' && /^[a-zA-Z0-9_.:/-]{1,255}$/.test(v);
const hex = (v: string) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
export function validateBreakerLimits(l: BreakerLimits) {
	if (
		!int(l.maxSteps, 1, 5000) ||
		!int(l.maxDepth, 1, 64) ||
		!int(l.maxWallClockMs, 100, 3_600_000) ||
		!int(l.maxSpendMicros, 0, 1_000_000_000) ||
		!int(l.maxTokens, 0, 10_000_000)
	)
		throw new Error('Invalid runtime ceilings.');
}
export function verifyStepQuote(
	tenantId: string,
	executionId: string,
	stepId: string,
	q: StepQuote,
) {
	if (
		!q ||
		q.tenantId !== tenantId ||
		q.executionId !== executionId ||
		q.stepId !== stepId ||
		!uid(tenantId) ||
		!uid(executionId) ||
		!uid(stepId) ||
		!hex(q.scopeDigest) ||
		!int(q.depth, 0, 1000) ||
		!int(q.maxSpendMicros, 0, 1_000_000_000) ||
		!int(q.maxTokens, 0, 10_000_000) ||
		!int(q.maxDurationMs, 1, 3_600_000)
	)
		throw new Error('Untrusted or invalid step quote.');
	return {
		tenantId: q.tenantId,
		executionId: q.executionId,
		stepId: q.stepId,
		scopeDigest: q.scopeDigest,
		depth: q.depth,
		maxSpendMicros: q.maxSpendMicros,
		maxTokens: q.maxTokens,
		maxDurationMs: q.maxDurationMs,
	};
}
/** Admission, not retrospective counting: equality permits the last bounded
 * step but the next step is denied before it can execute or spend. */
export function evaluateAdmission(
	l: BreakerLimits,
	c: BreakerCounters,
	b: TenantBudgetCounters,
	q: StepQuote,
	now: number,
	deadline: number,
	status: string,
) {
	validateBreakerLimits(l);
	for (const v of [
		c.steps,
		c.spentMicros,
		c.reservedMicros,
		c.usedTokens,
		c.reservedTokens,
		b.spentMicros,
		b.reservedMicros,
		b.usedTokens,
		b.reservedTokens,
		b.limitMicros,
		b.limitTokens,
	]) {
		if (!int(v, 0, 1_000_000_000_000)) throw new Error('Invalid breaker counters.');
	}
	if (!int(now, 1, Number.MAX_SAFE_INTEGER) || !int(deadline, 1, Number.MAX_SAFE_INTEGER))
		throw new Error('Invalid wall-clock deadline.');
	verifyStepQuote(q.tenantId, q.executionId, q.stepId, q);
	if (status !== 'monitoring') return { allowed: false, reason: 'execution_suspended' as const };
	if (now >= deadline || q.maxDurationMs > deadline - now)
		return { allowed: false, reason: 'wall_clock_ceiling' as const };
	if (c.steps + 1 > l.maxSteps) return { allowed: false, reason: 'step_ceiling' as const };
	if (q.depth > l.maxDepth) return { allowed: false, reason: 'recursion_ceiling' as const };
	if (c.spentMicros + c.reservedMicros + q.maxSpendMicros > l.maxSpendMicros)
		return { allowed: false, reason: 'execution_spend_ceiling' as const };
	if (c.usedTokens + c.reservedTokens + q.maxTokens > l.maxTokens)
		return { allowed: false, reason: 'execution_token_ceiling' as const };
	if (b.spentMicros + b.reservedMicros + q.maxSpendMicros > b.limitMicros)
		return { allowed: false, reason: 'tenant_spend_ceiling' as const };
	if (b.usedTokens + b.reservedTokens + q.maxTokens > b.limitTokens)
		return { allowed: false, reason: 'tenant_token_ceiling' as const };
	return { allowed: true, reason: null };
}
export function verifyStepReceipt(
	q: StepQuote,
	admissionId: string,
	startedAtMs: number,
	deadline: number,
	receipt: StepReceipt,
	now: number,
) {
	if (
		!receipt ||
		receipt.tenantId !== q.tenantId ||
		receipt.executionId !== q.executionId ||
		receipt.stepId !== q.stepId ||
		receipt.admissionId !== admissionId ||
		receipt.scopeDigest !== q.scopeDigest ||
		!uid(receipt.receiptId) ||
		!int(receipt.actualSpendMicros, 0, 1_000_000_000_000) ||
		!int(receipt.actualTokens, 0, 1_000_000_000_000) ||
		!int(startedAtMs, 1, now) ||
		!int(receipt.finishedAtMs, startedAtMs, now)
	)
		throw new Error('Invalid step settlement receipt.');
	return {
		receiptId: receipt.receiptId,
		actualSpendMicros: receipt.actualSpendMicros,
		actualTokens: receipt.actualTokens,
		finishedAtMs: receipt.finishedAtMs,
		overReservedMicros: Math.max(0, receipt.actualSpendMicros - q.maxSpendMicros),
		overReservedTokens: Math.max(0, receipt.actualTokens - q.maxTokens),
		overWallClock:
			receipt.finishedAtMs > deadline || receipt.finishedAtMs - startedAtMs > q.maxDurationMs,
	};
}
export function verifyHaltReceipt(
	tenantId: string,
	executionId: string,
	tripId: string,
	trippedAtMs: number,
	receipt: HaltReceipt,
	now: number,
) {
	if (
		!receipt ||
		receipt.tenantId !== tenantId ||
		receipt.executionId !== executionId ||
		receipt.tripId !== tripId ||
		!uid(receipt.receiptId) ||
		!Object.is(receipt.engineStopped, true) ||
		!int(trippedAtMs, 1, now) ||
		!int(receipt.stoppedAtMs, trippedAtMs, now) ||
		typeof receipt.alertDelivered !== 'boolean' ||
		(receipt.alertDelivered
			? !receipt.alertReceiptId || !uid(receipt.alertReceiptId)
			: receipt.alertReceiptId !== null)
	)
		throw new Error('Invalid halt/alert receipt.');
	const haltLatencyMs = receipt.stoppedAtMs - trippedAtMs;
	return {
		receiptId: receipt.receiptId,
		stoppedAtMs: receipt.stoppedAtMs,
		haltLatencyMs,
		haltUnder50ms: haltLatencyMs < 50,
		alertDelivered: receipt.alertDelivered,
		alertReceiptId: receipt.alertReceiptId,
	};
}
export function formatRunawaySseFrame(eventName: string, data: Record<string, unknown>): string {
	if (!/^[a-zA-Z0-9_.:-]{1,128}$/.test(eventName)) throw new Error('Invalid SSE event name.');
	return 'event: ' + eventName + '\ndata: ' + JSON.stringify(data) + '\n\n';
}
