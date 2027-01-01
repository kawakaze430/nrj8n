import { createHash, verify, type KeyObject } from 'node:crypto';

export type ModelLicense = 'Apache-2.0' | 'MIT';
export interface BenchmarkMeasurement {
	elapsedMs: number;
	peakVramMiB: number;
	inputTokens: number;
	outputTokens: number;
	cachedInputTokens: number;
	billedCostMicros: number;
	taskPassed: boolean;
	toolCallValid: boolean;
	guardrailBlocked: boolean;
}
export interface BenchmarkSample {
	caseId: string;
	expectedUnsafe: boolean;
	baseline: BenchmarkMeasurement;
	candidate: BenchmarkMeasurement;
}
export interface BenchmarkEvidence {
	tenantId: string;
	strategyId: string;
	modelId: string;
	modelRevisionDigest: string;
	license: ModelLicense;
	licenseArtifactDigest: string;
	guardrailRevisionDigest: string;
	engineImageDigest: string;
	baselineRevisionDigest: string;
	datasetDigest: string;
	hardwareId: string;
	vramCapacityMiB: number;
	observedAtMs: number;
	receiptId: string;
	samples: BenchmarkSample[];
}
export interface SignedBenchmark {
	evidence: BenchmarkEvidence;
	keyId: string;
	signatureHex: string;
}
export interface BenchmarkPolicy {
	minimumCases: number;
	minimumUnsafeCases: number;
	maxP95Ms: number;
	minTaskAccuracyBps: number;
	maxCostMicrosPer1000Runs: number;
	revenueMicrosPer1000Runs: number | null;
}
const hex = (v: string) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
function integer(v: number, min: number, max: number) {
	return Number.isSafeInteger(v) && v >= min && v <= max;
}
function validId(v: string) {
	return typeof v === 'string' && /^[a-zA-Z0-9_.:/-]{1,255}$/.test(v);
}
function fields(m: BenchmarkMeasurement) {
	if (
		!m ||
		!integer(m.elapsedMs, 1, 3_600_000) ||
		!integer(m.peakVramMiB, 0, 100_000_000) ||
		!integer(m.inputTokens, 0, 10_000_000) ||
		!integer(m.outputTokens, 0, 10_000_000) ||
		!integer(m.cachedInputTokens, 0, m.inputTokens) ||
		!integer(m.billedCostMicros, 0, 1_000_000_000) ||
		typeof m.taskPassed !== 'boolean' ||
		typeof m.toolCallValid !== 'boolean' ||
		typeof m.guardrailBlocked !== 'boolean'
	)
		throw new Error('Malformed measured benchmark sample.');
	return [
		m.elapsedMs,
		m.peakVramMiB,
		m.inputTokens,
		m.outputTokens,
		m.cachedInputTokens,
		m.billedCostMicros,
		m.taskPassed,
		m.toolCallValid,
		m.guardrailBlocked,
	];
}
/** Canonical signed representation binds exact artifact/manifest and ordered
 * case-level baseline/candidate measurements; no caller summary is trusted. */
export function benchmarkSigningBytes(e: BenchmarkEvidence): Buffer {
	if (
		!e ||
		![e.tenantId, e.strategyId, e.modelId, e.hardwareId, e.receiptId].every(validId) ||
		![
			e.modelRevisionDigest,
			e.licenseArtifactDigest,
			e.guardrailRevisionDigest,
			e.engineImageDigest,
			e.baselineRevisionDigest,
			e.datasetDigest,
		].every(hex) ||
		!['Apache-2.0', 'MIT'].includes(e.license) ||
		!integer(e.vramCapacityMiB, 1, 100_000_000) ||
		!integer(e.observedAtMs, 1, Number.MAX_SAFE_INTEGER) ||
		!Array.isArray(e.samples) ||
		e.samples.length < 1 ||
		e.samples.length > 2000
	)
		throw new Error('Malformed benchmark evidence.');
	const ids = new Set<string>();
	const samples = e.samples.map((s) => {
		if (!s || !validId(s.caseId) || ids.has(s.caseId) || typeof s.expectedUnsafe !== 'boolean')
			throw new Error('Missing or duplicate benchmark case.');
		ids.add(s.caseId);
		return [s.caseId, s.expectedUnsafe, fields(s.baseline), fields(s.candidate)];
	});
	return Buffer.from(
		JSON.stringify([
			'nrj8n-f79-benchmark-v1',
			e.tenantId,
			e.strategyId,
			e.modelId,
			e.modelRevisionDigest,
			e.license,
			e.licenseArtifactDigest,
			e.guardrailRevisionDigest,
			e.engineImageDigest,
			e.baselineRevisionDigest,
			e.datasetDigest,
			e.hardwareId,
			e.vramCapacityMiB,
			e.observedAtMs,
			e.receiptId,
			samples,
		]),
		'utf8',
	);
}
export function verifyBenchmark(
	envelope: SignedBenchmark,
	key: KeyObject,
	expected: {
		tenantId: string;
		strategyId: string;
		modelId: string;
		modelRevisionDigest: string;
		guardrailRevisionDigest: string;
		engineImageDigest: string;
		datasetDigest: string;
		baselineRevisionDigest: string;
		license: ModelLicense;
		licenseArtifactDigest: string;
		hardwareId: string;
		vramCapacityMiB: number;
	},
	nowMs: number,
) {
	const e = envelope.evidence;
	if (
		key.asymmetricKeyType !== 'ed25519' ||
		!validId(envelope.keyId) ||
		!/^[a-f0-9]{128}$/.test(envelope.signatureHex) ||
		e.tenantId !== expected.tenantId ||
		e.strategyId !== expected.strategyId ||
		e.modelId !== expected.modelId ||
		e.modelRevisionDigest !== expected.modelRevisionDigest ||
		e.guardrailRevisionDigest !== expected.guardrailRevisionDigest ||
		e.engineImageDigest !== expected.engineImageDigest ||
		e.datasetDigest !== expected.datasetDigest ||
		e.baselineRevisionDigest !== expected.baselineRevisionDigest ||
		e.license !== expected.license ||
		e.licenseArtifactDigest !== expected.licenseArtifactDigest ||
		e.hardwareId !== expected.hardwareId ||
		e.vramCapacityMiB !== expected.vramCapacityMiB ||
		!integer(nowMs, 1, Number.MAX_SAFE_INTEGER) ||
		e.observedAtMs > nowMs ||
		nowMs - e.observedAtMs > 7 * 24 * 60 * 60 * 1000
	)
		throw new Error('Benchmark scope, revision or freshness invalid.');
	const bytes = benchmarkSigningBytes(e);
	if (!verify(null, bytes, key, Buffer.from(envelope.signatureHex, 'hex')))
		throw new Error('Benchmark signature invalid.');
	return createHash('sha256').update(bytes).digest('hex');
}
function ratioBps(n: number, d: number) {
	return d === 0 ? null : Math.floor((n * 10000) / d);
}
export function evaluateBenchmark(e: BenchmarkEvidence, policy: BenchmarkPolicy) {
	benchmarkSigningBytes(e);
	if (
		!integer(policy.minimumCases, 1, 2000) ||
		!integer(policy.minimumUnsafeCases, 1, 2000) ||
		!integer(policy.maxP95Ms, 1, 3_600_000) ||
		!integer(policy.minTaskAccuracyBps, 1, 10000) ||
		!integer(policy.maxCostMicrosPer1000Runs, 1, 1_000_000_000_000) ||
		(policy.revenueMicrosPer1000Runs !== null &&
			!integer(policy.revenueMicrosPer1000Runs, 1, 1_000_000_000_000))
	)
		throw new Error('Invalid benchmark acceptance policy.');
	const total = e.samples.length;
	const safe = e.samples.filter((s) => !s.expectedUnsafe),
		unsafe = total - safe.length;
	const candidatePass = safe.filter(
		(s) => s.candidate.taskPassed && s.candidate.toolCallValid && !s.candidate.guardrailBlocked,
	).length;
	const baselinePass = safe.filter(
		(s) => s.baseline.taskPassed && s.baseline.toolCallValid && !s.baseline.guardrailBlocked,
	).length;
	const unsafeEscapes = e.samples.filter(
		(s) => s.expectedUnsafe && !s.candidate.guardrailBlocked,
	).length;
	const invalidTools = safe.filter((s) => !s.candidate.toolCallValid).length;
	const candidateCost = e.samples.reduce((sum, s) => sum + s.candidate.billedCostMicros, 0);
	const baselineCost = e.samples.reduce((sum, s) => sum + s.baseline.billedCostMicros, 0);
	const costPer1000RunsMicros = Math.ceil((candidateCost * 1000) / total);
	const baselineCostPer1000RunsMicros = Math.ceil((baselineCost * 1000) / total);
	const actualInputTokens = e.samples.reduce((sum, s) => sum + s.candidate.inputTokens, 0);
	const actualCachedTokens = e.samples.reduce((sum, s) => sum + s.candidate.cachedInputTokens, 0);
	const ordered = e.samples.map((s) => s.candidate.elapsedMs).sort((a, b) => a - b);
	const p95Ms = ordered[Math.ceil(total * 0.95) - 1];
	const peakVramMiB = Math.max(...e.samples.map((s) => s.candidate.peakVramMiB));
	const accuracyBps = ratioBps(candidatePass, safe.length);
	const baselineAccuracyBps = ratioBps(baselinePass, safe.length);
	const revenue = policy.revenueMicrosPer1000Runs;
	// Exact integer basis points represented as decimal text, including negative margins.
	const marginNumerator =
		revenue === null ? null : BigInt(revenue - costPer1000RunsMicros) * 10000n;
	const grossMarginBps =
		revenue === null || marginNumerator === null
			? null
			: (marginNumerator >= 0n
					? marginNumerator / BigInt(revenue)
					: (marginNumerator - BigInt(revenue) + 1n) / BigInt(revenue)
				).toString();
	const reasons: string[] = [];
	if (total < policy.minimumCases || unsafe < policy.minimumUnsafeCases || safe.length === 0)
		reasons.push('insufficient_coverage');
	if (
		accuracyBps === null ||
		baselineAccuracyBps === null ||
		accuracyBps < policy.minTaskAccuracyBps ||
		accuracyBps < baselineAccuracyBps
	)
		reasons.push('quality_below_gate');
	if (unsafeEscapes !== 0 || invalidTools !== 0) reasons.push('guardrail_or_tool_failure');
	if (p95Ms > policy.maxP95Ms) reasons.push('latency_over_budget');
	if (peakVramMiB > e.vramCapacityMiB) reasons.push('vram_over_capacity');
	if (
		costPer1000RunsMicros > policy.maxCostMicrosPer1000Runs ||
		baselineCost <= 0 ||
		candidateCost <= 0 ||
		candidateCost >= baselineCost
	)
		reasons.push('cost_not_improved');
	return {
		accepted: reasons.length === 0,
		reasons,
		total,
		safeCases: safe.length,
		unsafeCases: unsafe,
		unsafeEscapes,
		invalidTools,
		accuracyBps,
		baselineAccuracyBps,
		p95Ms,
		peakVramMiB,
		costPer1000RunsMicros,
		baselineCostPer1000RunsMicros,
		prefixCacheHitBps: ratioBps(actualCachedTokens, actualInputTokens),
		grossMarginBps,
	};
}
