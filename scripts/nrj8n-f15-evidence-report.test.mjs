import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { assembleEvidence } from './nrj8n-f15-evidence-report.mjs';

test('parses actual count formats, binds run and omits raw logs; rejects missing or contradictory measurements', () => {
	const dir = mkdtempSync(join(tmpdir(), 'nrj8n-f15-fixture-'));
	const context = {
		headSha: 'a'.repeat(40),
		checkoutSha: 'b'.repeat(40),
		runId: '123',
		attempt: 2,
	};
	const write = (name, value) =>
		writeFileSync(join(dir, name), typeof value === 'string' ? value : JSON.stringify(value));
	try {
		write(
			'contract.tap',
			'TAP version 13\n# tests 3\n# pass 3\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\nprivate-test-log\n',
		);
		write('drift.status', 'passed\n');
		write('host-vitest.json', {
			numTotalTests: 4,
			numPassedTests: 3,
			numFailedTests: 0,
			numPendingTests: 1,
			numTodoTests: 0,
			testResults: [{ private: 'do-not-upload' }],
		});
		write('host-load.json', {
			schemaVersion: 1,
			denials: 28,
			samples: Array.from({ length: 50 }, (_, i) => i + 1),
		});
		const evidence = assembleEvidence(dir, context);
		assert.deepEqual(
			evidence.reports.map((r) => [r.reportId, r.total, r.passed, r.skipped]),
			[
				['contract-drift', 3, 3, 0],
				['postgres-regression', 4, 3, 1],
				['native-load', 50, 50, 0],
				['native-idor', 28, 28, 0],
			],
		);
		assert.equal(evidence.headSha, context.headSha);
		assert.equal(evidence.attempt, 2);
		assert(!JSON.stringify(evidence).includes('private-test-log'));
		assert(!JSON.stringify(evidence).includes('do-not-upload'));
		assert(evidence.reports.every((r) => /^[a-f0-9]{64}$/.test(r.artifactDigest)));
		write('host-load.json', { schemaVersion: 1, denials: 27, samples: Array(50).fill(1) });
		assert.throws(() => assembleEvidence(dir, context), /missing/);
		write('host-load.json', { schemaVersion: 1, denials: 28, samples: Array(50).fill(1) });
		write('host-vitest.json', {
			numTotalTests: 8,
			numPassedTests: 3,
			numFailedTests: 0,
			numPendingTests: 1,
			numTodoTests: 0,
			testResults: [{}],
		});
		assert.throws(() => assembleEvidence(dir, context), /Inconsistent/);
		assert.throws(() => assembleEvidence(dir, { ...context, headSha: 'wrong' }), /Invalid hosted/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
