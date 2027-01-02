import { createHash } from 'node:crypto';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const integer = (x, max = 10000000) => Number.isSafeInteger(x) && x >= 0 && x <= max;
function bounded(dir, name, max) {
	const path = join(dir, name),
		stat = statSync(path);
	if (!stat.isFile() || stat.size < 1 || stat.size > max)
		throw Error('Missing or oversized evidence: ' + name);
	const bytes = readFileSync(path);
	if (bytes.length !== stat.size) throw Error('Evidence file changed.');
	return bytes;
}
function count(tap, key) {
	const matches = [...tap.matchAll(new RegExp('^# ' + key + ' ([0-9]+)$', 'gm'))];
	if (matches.length !== 1) throw Error('Missing or duplicate TAP count: ' + key);
	const n = Number(matches[0][1]);
	if (!integer(n)) throw Error('Invalid TAP count.');
	return n;
}
function report(
	reportId,
	kind,
	artifactDigest,
	total,
	passed,
	failed,
	skipped,
	latencySamplesMs = [],
) {
	if (
		![total, passed, failed, skipped].every((v) => integer(v)) ||
		total < 1 ||
		total !== passed + failed + skipped
	)
		throw Error('Inconsistent report counts: ' + reportId);
	return { reportId, kind, artifactDigest, total, passed, failed, skipped, latencySamplesMs };
}
export function assembleEvidence(directory, context) {
	const { headSha, checkoutSha, runId, attempt } = context;
	if (
		!/^[a-f0-9]{40}$/.test(headSha) ||
		!/^[a-f0-9]{40}$/.test(checkoutSha) ||
		!/^[1-9][0-9]{0,24}$/.test(runId) ||
		!integer(attempt, 1000) ||
		attempt < 1
	)
		throw Error('Invalid hosted run context.');
	const tapBytes = bounded(directory, 'contract.tap', 2 * 1024 * 1024),
		tap = tapBytes.toString('utf8'),
		drift = bounded(directory, 'drift.status', 64);
	if (drift.toString('utf8').trim() !== 'passed')
		throw Error('Exact base/head drift check did not succeed.');
	const contract = report(
		'contract-drift',
		'contract',
		digest(Buffer.concat([tapBytes, drift])),
		count(tap, 'tests'),
		count(tap, 'pass'),
		count(tap, 'fail') + count(tap, 'cancelled'),
		count(tap, 'skipped') + count(tap, 'todo'),
	);
	const hostBytes = bounded(directory, 'host-vitest.json', 16 * 1024 * 1024),
		host = JSON.parse(hostBytes.toString('utf8'));
	if (
		!host ||
		typeof host !== 'object' ||
		!Array.isArray(host.testResults) ||
		host.testResults.length < 1 ||
		![
			host.numTotalTests,
			host.numPassedTests,
			host.numFailedTests,
			host.numPendingTests,
			host.numTodoTests,
		].every((x) => integer(x))
	)
		throw Error('Invalid Vitest JSON report.');
	const regression = report(
		'postgres-regression',
		'regression',
		digest(hostBytes),
		host.numTotalTests,
		host.numPassedTests,
		host.numFailedTests,
		host.numPendingTests + host.numTodoTests,
	);
	const sampleBytes = bounded(directory, 'host-load.json', 65536),
		sample = JSON.parse(sampleBytes.toString('utf8'));
	if (
		!sample ||
		Object.keys(sample).sort().join(',') !== 'denials,samples,schemaVersion' ||
		sample.schemaVersion !== 1 ||
		sample.denials !== 28 ||
		!Array.isArray(sample.samples) ||
		sample.samples.length !== 50 ||
		sample.samples.some((x) => typeof x !== 'number' || !Number.isFinite(x) || x < 0 || x > 3600000)
	)
		throw Error('Actual bounded load and IDOR evidence missing.');
	return {
		schemaVersion: 1,
		headSha,
		checkoutSha,
		runId,
		attempt,
		reports: [
			contract,
			regression,
			report(
				'native-load',
				'load',
				digest(sampleBytes),
				sample.samples.length,
				sample.samples.length,
				0,
				0,
				sample.samples,
			),
			report('native-idor', 'idor', digest(sampleBytes), sample.denials, sample.denials, 0, 0),
		],
	};
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	const dir = process.argv[2];
	if (!dir) throw Error('Evidence directory required.');
	const evidence = assembleEvidence(dir, {
		headSha: process.env.NRJ8N_F15_HEAD_SHA,
		checkoutSha: process.env.NRJ8N_F15_CHECKOUT_SHA,
		runId: process.env.GITHUB_RUN_ID,
		attempt: Number(process.env.GITHUB_RUN_ATTEMPT),
	});
	writeFileSync(join(dir, 'nrj8n-ci-evidence.json'), JSON.stringify(evidence), { flag: 'wx' });
	console.log('Wrote sanitized, exact-run hosted quality report.');
}
