import { createHmac } from 'node:crypto';

export type AiModelTier = 'fast-slm' | 'balanced' | 'reasoning' | 'byok-local';
export interface AiRouteScope {
	tenantId: string;
	workflowId: string;
}
export interface AiRouteQuote extends AiRouteScope {
	quoteId: string;
	modelId: string;
	modelRevisionDigest: string;
	tier: AiModelTier;
	execution: 'local' | 'external';
	costCeilingMicros: number;
	maxOutputTokens: number;
	estimatedLatencyMs: number;
	expiresAtMs: number;
	policyDigest: string;
}
export interface AiRouteLimits {
	tier: AiModelTier;
	maxCostMicros: number;
	maxLatencyMs: number;
	maxOutputTokens: number;
	allowLocalFallback: boolean;
}
export interface GuardedDlpReceipt extends AiRouteScope {
	operationId: string;
	runId: string;
	purpose: 'input' | 'output';
	destinationType: 'r38_llm';
	status: 'ready' | 'blocked';
	policyDigest: string;
	expiresAtMs: number;
}
export interface ModelExecutionReceipt extends AiRouteScope {
	operationId: string;
	quoteId: string;
	modelRevisionDigest: string;
	receiptId: string;
	completed: true;
	billedMicros: number;
	elapsedMs: number;
	outputTokens: number;
	outputText: string;
}
const hex = (value: string) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const uid = (value: string) => typeof value === 'string' && /^[a-zA-Z0-9_.:/-]{1,255}$/.test(value);
const int = (value: number, min: number, max: number) =>
	Number.isSafeInteger(value) && value >= min && value <= max;
export function validateAiLimits(limits: AiRouteLimits) {
	if (
		!['fast-slm', 'balanced', 'reasoning', 'byok-local'].includes(limits.tier) ||
		!int(limits.maxCostMicros, 0, 100_000_000) ||
		!int(limits.maxLatencyMs, 50, 60_000) ||
		!int(limits.maxOutputTokens, 1, 100_000) ||
		typeof limits.allowLocalFallback !== 'boolean'
	)
		throw new Error('Invalid AI route limits.');
}
/** Quote sources are trusted server-side model/pricing policy, not caller or
 * mock route names. Invalid/unavailable quotes never invent a local model. */
export function selectAiQuote(
	scope: AiRouteScope,
	limits: AiRouteLimits,
	quotes: readonly AiRouteQuote[],
	now: number,
) {
	validateAiLimits(limits);
	if (
		!uid(scope.tenantId) ||
		!uid(scope.workflowId) ||
		!int(now, 1, Number.MAX_SAFE_INTEGER) ||
		!Array.isArray(quotes) ||
		quotes.length > 50
	)
		throw new Error('Invalid AI quote context.');
	const candidates = quotes.filter((q) => {
		if (
			!q ||
			q.tenantId !== scope.tenantId ||
			q.workflowId !== scope.workflowId ||
			!uid(q.quoteId) ||
			!uid(q.modelId) ||
			!hex(q.modelRevisionDigest) ||
			!hex(q.policyDigest) ||
			!['fast-slm', 'balanced', 'reasoning', 'byok-local'].includes(q.tier) ||
			!['local', 'external'].includes(q.execution) ||
			!int(q.costCeilingMicros, 0, limits.maxCostMicros) ||
			!int(q.maxOutputTokens, 1, limits.maxOutputTokens) ||
			!int(q.estimatedLatencyMs, 1, limits.maxLatencyMs) ||
			!int(q.expiresAtMs, now + 1, now + 600_000)
		)
			return false;
		if (limits.tier === 'byok-local' && q.execution !== 'local') return false;
		return q.tier === limits.tier || (limits.allowLocalFallback && q.execution === 'local');
	});
	candidates.sort(
		(a, b) =>
			Number(b.tier === limits.tier) - Number(a.tier === limits.tier) ||
			a.costCeilingMicros - b.costCeilingMicros ||
			a.estimatedLatencyMs - b.estimatedLatencyMs ||
			(a.quoteId < b.quoteId ? -1 : a.quoteId > b.quoteId ? 1 : 0),
	);
	const selected = candidates[0];
	if (!selected) return null;
	return {
		tenantId: selected.tenantId,
		workflowId: selected.workflowId,
		quoteId: selected.quoteId,
		modelId: selected.modelId,
		modelRevisionDigest: selected.modelRevisionDigest,
		tier: selected.tier,
		execution: selected.execution,
		costCeilingMicros: selected.costCeilingMicros,
		maxOutputTokens: selected.maxOutputTokens,
		estimatedLatencyMs: selected.estimatedLatencyMs,
		expiresAtMs: selected.expiresAtMs,
		policyDigest: selected.policyDigest,
	};
}
export function canReserveAiBudget(
	spent: number,
	reserved: number,
	requested: number,
	limit: number,
) {
	if (
		!int(spent, 0, 1_000_000_000_000) ||
		!int(reserved, 0, 1_000_000_000_000) ||
		!int(requested, 0, 100_000_000) ||
		!int(limit, 0, 1_000_000_000_000)
	)
		throw new Error('Invalid bounded budget accounting.');
	return spent + reserved + requested <= limit;
}
export function verifyGuardedDlp(
	scope: AiRouteScope,
	operationId: string,
	purpose: 'input' | 'output',
	receipt: GuardedDlpReceipt,
	now: number,
) {
	if (
		!receipt ||
		receipt.tenantId !== scope.tenantId ||
		receipt.workflowId !== scope.workflowId ||
		receipt.operationId !== operationId ||
		receipt.purpose !== purpose ||
		receipt.destinationType !== 'r38_llm' ||
		!uid(receipt.runId) ||
		!hex(receipt.policyDigest) ||
		!int(receipt.expiresAtMs, now + 1, now + 86_400_000) ||
		!['ready', 'blocked'].includes(receipt.status)
	)
		throw new Error('DLP receipt is invalid, stale or mismatched.');
	return {
		tenantId: receipt.tenantId,
		workflowId: receipt.workflowId,
		operationId: receipt.operationId,
		runId: receipt.runId,
		purpose: receipt.purpose,
		destinationType: receipt.destinationType,
		status: receipt.status,
		policyDigest: receipt.policyDigest,
		expiresAtMs: receipt.expiresAtMs,
	};
}
export function classifyAiReceipt(
	scope: AiRouteScope,
	operationId: string,
	quote: AiRouteQuote,
	limits: AiRouteLimits,
	receipt: ModelExecutionReceipt,
) {
	if (
		!receipt ||
		receipt.tenantId !== scope.tenantId ||
		receipt.workflowId !== scope.workflowId ||
		receipt.operationId !== operationId ||
		receipt.quoteId !== quote.quoteId ||
		receipt.modelRevisionDigest !== quote.modelRevisionDigest ||
		!uid(receipt.receiptId) ||
		!Object.is(receipt.completed, true) ||
		!int(receipt.billedMicros, 0, 1_000_000_000_000) ||
		!int(receipt.elapsedMs, 0, 3_600_000) ||
		!int(receipt.outputTokens, 0, 10_000_000) ||
		typeof receipt.outputText !== 'string' ||
		!receipt.outputText ||
		Buffer.byteLength(receipt.outputText, 'utf8') > 65_536
	)
		throw new Error('Invalid model execution receipt.');
	return {
		receiptId: receipt.receiptId,
		billedMicros: receipt.billedMicros,
		elapsedMs: receipt.elapsedMs,
		outputTokens: receipt.outputTokens,
		overBudget: receipt.billedMicros > quote.costCeilingMicros,
		overLatency: receipt.elapsedMs > limits.maxLatencyMs,
		overTokens: receipt.outputTokens > quote.maxOutputTokens,
	};
}
export function scopedAiDigest(
	key: Buffer,
	scope: AiRouteScope,
	actorId: string,
	purpose: string,
	value: string,
) {
	if (
		!Buffer.isBuffer(key) ||
		key.length !== 32 ||
		!uid(scope.tenantId) ||
		!uid(scope.workflowId) ||
		!uid(actorId) ||
		!uid(purpose) ||
		typeof value !== 'string' ||
		Buffer.byteLength(value, 'utf8') > 262_144
	)
		throw new Error('Invalid AI request identity.');
	return createHmac('sha256', key)
		.update(
			JSON.stringify(['nrj8n-r38-request-v1', scope.tenantId, scope.workflowId, actorId, purpose]),
		)
		.update('\0')
		.update(value, 'utf8')
		.digest('hex');
}
