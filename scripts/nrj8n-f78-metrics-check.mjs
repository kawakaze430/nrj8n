import assert from 'node:assert/strict';
import { summarizeTopologyPairs } from '../packages/core/src/prod-batch-16/features/r03-f78-measured-metrics.ts';
const cohort = (candidateCost = 7500, candidateLatency = 75) =>
	Array.from({ length: 1000 }, (_, i) => ({
		eventId: 'run-' + i,
		baselineCostMicros: 10000,
		candidateCostMicros: candidateCost,
		baselineLatencyMs: 100,
		candidateLatencyMs: candidateLatency,
		outputParity: true,
		baselineSuccess: true,
		baselineJsonValid: true,
		candidateJsonValid: true,
		baselineQualityBps: 10000,
		candidateQualityBps: 10000,
		externalWrites: 0,
		blockedWrites: 0,
	}));
let positive = 0,
	negative = 0;
for (let i = 0; i < 50; i++) {
	const pairs = cohort(7500 - i, 75),
		r = summarizeTopologyPairs(pairs, 12345 + i, true);
	assert.equal(r.passes, true);
	assert.equal(r.sampleCount, 1000);
	assert.equal(r.costReductionBps, Math.floor(((2500 + i) * 10000) / 10000));
	assert.equal(r.projectedMonthlySavingsMicros, (BigInt(2500 + i) * BigInt(12345 + i)).toString());
	positive++;
	const exact = cohort(7501, 76);
	assert.equal(summarizeTopologyPairs(exact, 12345 + i, true).passes, false);
	negative++;
	for (const patch of [
		{ outputParity: false },
		{ externalWrites: 1 },
		{ blockedWrites: 1 },
		{ baselineSuccess: false },
		{ candidateJsonValid: false },
		{ candidateQualityBps: 9999 },
	]) {
		const broken = cohort();
		Object.assign(broken[i], patch);
		assert.equal(summarizeTopologyPairs(broken, 12345 + i, true).passes, false);
		negative++;
	}
	assert.equal(summarizeTopologyPairs(cohort(7500, 101), 12345 + i, true).passes, false);
	negative++;
	assert.equal(summarizeTopologyPairs(cohort(10001, 75), 12345 + i, true).passes, false);
	negative++;
	assert.equal(summarizeTopologyPairs(cohort(), 12345 + i, false).passes, false);
	negative++;
	const duplicate = cohort();
	duplicate[1].eventId = duplicate[0].eventId;
	assert.throws(() => summarizeTopologyPairs(duplicate, 1000, true));
	negative++;
}
const rows = cohort(10000, 100);
for (let i = 0; i < 50; i++) rows[i].candidateLatencyMs = 100000;
assert.equal(summarizeTopologyPairs(rows, 1000, true).candidateP95, 100);
rows[50].candidateLatencyMs = 100000;
assert.equal(summarizeTopologyPairs(rows, 1000, true).candidateP95, 100000);
assert.equal(summarizeTopologyPairs(cohort(10000, 75), 1000, true).passes, true);
assert.throws(() => summarizeTopologyPairs(cohort().slice(0, 999), 1000, true));
console.log(
	positive +
		' eligible measured cohorts, ' +
		negative +
		' ineligible/rejected cohorts, exact monthly microdollars and nearest-rank p95 verified',
);
