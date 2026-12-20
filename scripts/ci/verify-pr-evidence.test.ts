import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
	runVerification,
	scanFilesForViolations,
	validateTestReport,
} from './verify-pr-evidence.mjs';

const tempDirs: string[] = [];

function makeTempDir(): string {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nrj8n-evidence-test-'));
	tempDirs.push(dir);
	return dir;
}

afterEach(() => {
	while (tempDirs.length > 0) {
		const dir = tempDirs.pop();
		if (dir && fs.existsSync(dir)) {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	}
});

describe('verify-pr-evidence.mjs', () => {
	it('passes on a 100% green Vitest JSON report and clean production files', () => {
		const dir = makeTempDir();
		const reportPath = path.join(dir, 'report.json');
		const prodFile = path.join(dir, 'service.ts');
		fs.writeFileSync(
			reportPath,
			JSON.stringify({
				success: true,
				numTotalTests: 3,
				numPassedTests: 3,
				numFailedTests: 0,
				numPendingTests: 0,
				numTodoTests: 0,
				testResults: [
					{
						name: 'suite.test.ts',
						status: 'passed',
						assertionResults: [{ status: 'passed' }, { status: 'passed' }, { status: 'passed' }],
					},
				],
			}),
		);
		fs.writeFileSync(prodFile, 'export const ok = true;\n');

		const res = runVerification(['--test-report', reportPath, '--files', prodFile]);
		expect(res.passed).toBe(true);
		expect(res.errors).toEqual([]);
		expect(res.summary.passedTests).toBe(3);
	});

	it('fails closed when report has skipped tests or failures', () => {
		const dir = makeTempDir();
		const reportPath = path.join(dir, 'report.json');
		fs.writeFileSync(
			reportPath,
			JSON.stringify({
				success: true,
				numTotalTests: 2,
				numPassedTests: 1,
				numFailedTests: 0,
				numPendingTests: 1,
				testResults: [
					{
						name: 'suite.test.ts',
						status: 'passed',
						assertionResults: [{ status: 'passed' }, { status: 'skipped' }],
					},
				],
			}),
		);

		const res = validateTestReport(reportPath);
		expect(res.errors.some((e) => e.includes('skipped'))).toBe(true);
	});

	it('fails closed when report file is missing', () => {
		const res = validateTestReport('/nonexistent/report.json');
		expect(res.errors.length).toBeGreaterThan(0);
	});

	it('rejects continue-on-error: true in workflow files and FNV-1a/spoofed headers in prod code', () => {
		const dir = makeTempDir();
		const wfDir = path.join(dir, '.github', 'workflows');
		fs.mkdirSync(wfDir, { recursive: true });
		const wfFile = path.join(wfDir, 'bad.yml');
		fs.writeFileSync(wfFile, 'jobs:\n  test:\n    continue-on-error: true\n');

		const badRoute = path.join(dir, 'feature-routes.ts');
		fs.writeFileSync(
			badRoute,
			[
				'const h = 0x811c9dc5;',
				'const cache = new Map<string, string>();',
				"const tid = req.headers['x-tenant-id'] ?? 'default';",
				'export { h, cache, tid };',
			].join('\n'),
		);

		const violations = scanFilesForViolations([wfFile, badRoute]);
		expect(violations.some((v) => v.includes('continue-on-error-true'))).toBe(true);
		expect(violations.some((v) => v.includes('fnv1a-placeholder-hash'))).toBe(true);
		expect(violations.some((v) => v.includes('volatile-route-map'))).toBe(true);
		expect(violations.some((v) => v.includes('spoofable-identity-header-trust'))).toBe(true);
	});
});
