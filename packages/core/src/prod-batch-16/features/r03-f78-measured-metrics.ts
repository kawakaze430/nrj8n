/** Arithmetic on already verified, matched native replay receipts. No model
 * guesses, optimization-label multipliers or user-supplied cost baseline. */
export interface MeasuredTopologyPair {
	eventId: string;
	baselineCostMicros: number;
	candidateCostMicros: number;
	baselineLatencyMs: number;
	candidateLatencyMs: number;
	outputParity: boolean;
	baselineSuccess: boolean;
	baselineJsonValid: boolean;
	candidateJsonValid: boolean;
	baselineQualityBps: number;
	candidateQualityBps: number;
	externalWrites: number;
	blockedWrites: number;
}
const count = (n: number, max: number) => Number.isSafeInteger(n) && n >= 0 && n <= max;
function validatePair(p: MeasuredTopologyPair) {
	if (
		typeof p.eventId !== 'string' ||
		!p.eventId ||
		p.eventId.length > 160 ||
		![p.baselineCostMicros, p.candidateCostMicros].every((n) => count(n, 1_000_000_000_000)) ||
		![p.baselineLatencyMs, p.candidateLatencyMs].every((n) => count(n, 3600000)) ||
		![p.baselineQualityBps, p.candidateQualityBps].every((n) => count(n, 10000)) ||
		![p.externalWrites, p.blockedWrites].every((n) => count(n, 1000000)) ||
		![p.outputParity, p.baselineSuccess, p.baselineJsonValid, p.candidateJsonValid].every(
			(v) => typeof v === 'boolean',
		)
	)
		throw Error('Invalid verified topology pair.');
}
const p95 = (a: number[]) => [...a].sort((x, y) => x - y)[Math.ceil(a.length * 0.95) - 1];
function basisPoints(a: bigint, b: bigint) {
	if (a === 0n) return null;
	const value = ((a - b) * 10000n) / a;
	if (value < BigInt(Number.MIN_SAFE_INTEGER) || value > BigInt(Number.MAX_SAFE_INTEGER))
		throw Error('Measured ratio out of bounds.');
	return Number(value);
}
export function summarizeTopologyPairs(
	pairs: readonly MeasuredTopologyPair[],
	observedMonthlyExecutions: number,
	nativePromotionEligible: boolean,
) {
	if (
		pairs.length !== 1000 ||
		new Set(pairs.map((x) => x.eventId)).size !== 1000 ||
		!count(observedMonthlyExecutions, 1000000000) ||
		observedMonthlyExecutions < 1000 ||
		typeof nativePromotionEligible !== 'boolean'
	)
		throw Error('Exactly 1,000 distinct matched receipts and observed 30-day volume required.');
	let baseline = 0n,
		candidate = 0n,
		nonParity = 0,
		writes = 0,
		blockedWrites = 0,
		qualityRegressions = 0,
		invalidJson = 0,
		baselineFailures = 0;
	for (const p of pairs) {
		validatePair(p);
		baseline += BigInt(p.baselineCostMicros);
		candidate += BigInt(p.candidateCostMicros);
		if (!p.outputParity) nonParity++;
		if (!p.baselineSuccess) baselineFailures++;
		if (!p.baselineJsonValid || !p.candidateJsonValid) invalidJson++;
		if (p.candidateQualityBps < p.baselineQualityBps) qualityRegressions++;
		writes += p.externalWrites;
		blockedWrites += p.blockedWrites;
	}
	const baseP95 = p95(pairs.map((p) => p.baselineLatencyMs)),
		candidateP95 = p95(pairs.map((p) => p.candidateLatencyMs)),
		costReductionBps = basisPoints(baseline, candidate),
		latencyReductionBps = basisPoints(BigInt(baseP95), BigInt(candidateP95));
	const improved = (costReductionBps ?? -1) >= 2500 || (latencyReductionBps ?? -1) >= 2500,
		noWorse = candidate <= baseline && candidateP95 <= baseP95;
	const passes =
		nativePromotionEligible &&
		improved &&
		noWorse &&
		nonParity === 0 &&
		writes === 0 &&
		blockedWrites === 0 &&
		qualityRegressions === 0 &&
		invalidJson === 0 &&
		baselineFailures === 0;
	const monthlyCost = (amount: bigint) =>
		((amount * BigInt(observedMonthlyExecutions)) / 1000n).toString();
	// Floor projected savings rather than rounding up. This is a projection,
	// not realized savings or a promise of future traffic.
	const savings = baseline > candidate ? baseline - candidate : 0n;
	return {
		passes,
		sampleCount: pairs.length,
		nonParity,
		writes,
		blockedWrites,
		qualityRegressions,
		invalidJson,
		baselineFailures,
		baselineCostMicros: baseline.toString(),
		candidateCostMicros: candidate.toString(),
		costReductionBps,
		baseP95,
		candidateP95,
		latencyReductionBps,
		observedMonthlyExecutions,
		projectedBaselineMonthlyMicros: monthlyCost(baseline),
		projectedCandidateMonthlyMicros: monthlyCost(candidate),
		projectedMonthlySavingsMicros: monthlyCost(savings),
	};
}
