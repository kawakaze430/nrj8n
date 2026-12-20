#!/usr/bin/env node
/**
 * Fail-closed PR Evidence & Production-Readiness Verification Gate for nrj8n.
 *
 * Usage:
 *   node scripts/ci/verify-pr-evidence.mjs --test-report <vitest-report.json> [--diff <diff.patch>] [--files <file1,file2,...>]
 *
 * Exits 0 ONLY when:
 *   1. The JSON test report parses cleanly, has > 0 tests, 0 failures, 0 skipped/pending/todo tests, and success === true.
 *   2. Static production-readiness & security checks find ZERO violations:
 *      - No `continue-on-error: true` in GitHub Actions workflows
 *      - No spoofable identity/role headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`) trusted as auth sources
 *      - No non-cryptographic placeholder hashes (FNV-1a constants `0x811c9dc5`/`2166136261`, `createHash('md5')`) in production code
 *      - No `new Map(` volatile runtime repository adapters in production route handlers (`routes/` or `*-routes.ts`)
 *      - No unimplemented stubs (`throw new Error('Not implemented')`)
 */

import fs from 'node:fs';
import path from 'node:path';

/**
 * @typedef {{ passed: boolean; errors: string[]; summary: { totalTests: number; passedTests: number; failedTests: number; skippedTests: number; checkedFiles: number } }} VerificationResult
 */

const FORBIDDEN_WORKFLOW_PATTERNS = [
	{
		name: 'continue-on-error-true',
		regex: /^\s*continue-on-error\s*:\s*true\b/m,
		message: 'Workflow contains forbidden `continue-on-error: true` directive.',
	},
	{
		name: 'pull-request-target',
		regex: /^\s*pull_request_target\s*:/m,
		message:
			'Workflow uses privileged `pull_request_target` trigger instead of read-only `pull_request`.',
	},
];

const FORBIDDEN_PROD_CODE_PATTERNS = [
	{
		name: 'fnv1a-placeholder-hash',
		regex: /\b(?:0x811c9dc5|2166136261|0x01000193|16777619)\b/i,
		message: 'Production code contains non-cryptographic FNV-1a placeholder hash constant.',
	},
	{
		name: 'md5-placeholder-hash',
		regex: /createHash\s*\(\s*['"]md5['"]\s*\)/i,
		message: 'Production code uses weak MD5 hash instead of SHA-256/HMAC-SHA256.',
	},
	{
		name: 'not-implemented-stub',
		regex: /throw\s+new\s+Error\s*\(\s*['"]Not implemented/i,
		message: 'Production code contains unimplemented stub.',
	},
	{
		name: 'spoofable-identity-header-trust',
		regex:
			/(?:req\.headers|headers\.get)\s*(?:\[|\()\s*['"](?:x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions)['"]\s*(?:\]|\))\s*(?:\?\?|\|\||as\s+string)/i,
		message:
			'Production code trusts spoofable identity/role headers (x-tenant-id, x-actor-id, x-actor-roles, x-actor-permissions) as auth source.',
	},
];

const FORBIDDEN_ROUTE_MEMORY_MAP_REGEX = /\bnew\s+Map\s*</;

/**
 * Validate a Vitest / Jest compatible JSON test report fail-closed.
 * @param {string} reportPath
 * @returns {{ errors: string[]; totalTests: number; passedTests: number; failedTests: number; skippedTests: number }}
 */
export function validateTestReport(reportPath) {
	const errors = [];
	if (!reportPath || !fs.existsSync(reportPath)) {
		return {
			errors: [`Test report file not found: ${reportPath || '(missing --test-report)'}`],
			totalTests: 0,
			passedTests: 0,
			failedTests: 0,
			skippedTests: 0,
		};
	}

	let parsed;
	try {
		parsed = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
	} catch (err) {
		return {
			errors: [
				`Failed to parse test report JSON (${reportPath}): ${err instanceof Error ? err.message : String(err)}`,
			],
			totalTests: 0,
			passedTests: 0,
			failedTests: 0,
			skippedTests: 0,
		};
	}

	const totalTests = Number(parsed.numTotalTests ?? 0);
	const passedTests = Number(parsed.numPassedTests ?? 0);
	const failedTests = Number(parsed.numFailedTests ?? 0);
	const pendingTests = Number(parsed.numPendingTests ?? 0);
	const todoTests = Number(parsed.numTodoTests ?? 0);

	let skippedAssertions = 0;
	if (Array.isArray(parsed.testResults)) {
		for (const suite of parsed.testResults) {
			if (suite.status === 'failed') {
				errors.push(`Test suite failed: ${suite.name || 'unknown'}`);
			}
			if (Array.isArray(suite.assertionResults)) {
				for (const assertion of suite.assertionResults) {
					if (
						assertion.status === 'skipped' ||
						assertion.status === 'pending' ||
						assertion.status === 'todo'
					) {
						skippedAssertions += 1;
					}
				}
			}
		}
	}

	const skippedTests = Math.max(pendingTests + todoTests, skippedAssertions);

	if (totalTests <= 0) {
		errors.push('Test report contains 0 tests; at least 1 passing test is required.');
	}
	if (parsed.success !== true) {
		errors.push(`Test report success flag is not true (got ${String(parsed.success)}).`);
	}
	if (failedTests > 0) {
		errors.push(`Test report has ${failedTests} failed test(s).`);
	}
	if (skippedTests > 0) {
		errors.push(
			`Test report has ${skippedTests} skipped/pending/todo test(s); zero skipped tests allowed.`,
		);
	}
	if (passedTests !== totalTests && totalTests > 0) {
		errors.push(`Passed tests (${passedTests}) does not equal total tests (${totalTests}).`);
	}

	return { errors, totalTests, passedTests, failedTests, skippedTests };
}

/**
 * Scan source/workflow files for forbidden shortcuts and security anti-patterns.
 * @param {string[]} filePaths
 * @returns {string[]}
 */
export function scanFilesForViolations(filePaths) {
	const errors = [];
	for (const rawPath of filePaths) {
		if (!rawPath || !fs.existsSync(rawPath)) continue;
		const stat = fs.statSync(rawPath);
		if (!stat.isFile()) continue;
		const normalized = rawPath.replace(/\\/g, '/');
		const content = fs.readFileSync(rawPath, 'utf8');

		if (normalized.includes('.github/workflows/') && /\.ya?ml$/i.test(normalized)) {
			for (const rule of FORBIDDEN_WORKFLOW_PATTERNS) {
				if (rule.regex.test(content)) {
					errors.push(`${normalized}: [${rule.name}] ${rule.message}`);
				}
			}
			continue;
		}

		// Skip test files and verification script itself for production code rules
		if (
			normalized.includes('__tests__/') ||
			/\.test\.[cm]?[jt]sx?$/i.test(normalized) ||
			normalized.endsWith('verify-pr-evidence.mjs')
		) {
			continue;
		}

		if (/\.[cm]?[jt]sx?$/i.test(normalized)) {
			for (const rule of FORBIDDEN_PROD_CODE_PATTERNS) {
				if (rule.regex.test(content)) {
					errors.push(`${normalized}: [${rule.name}] ${rule.message}`);
				}
			}
			const isRouteFile =
				/(?:^|\/)(?:routes\/|.*-routes\.[jt]s$|.*router\.[jt]s$)/i.test(normalized) &&
				!normalized.includes('editor-ui/src/app/router.ts');
			if (isRouteFile && FORBIDDEN_ROUTE_MEMORY_MAP_REGEX.test(content)) {
				errors.push(
					`${normalized}: [volatile-route-map] Production API route file instantiates a volatile in-memory Map instead of a DB repository.`,
				);
			}
		}
	}
	return errors;
}

/**
 * Parse CLI args and execute full verification.
 * @param {string[]} argv
 * @returns {VerificationResult}
 */
export function runVerification(argv) {
	let testReportPath = '';
	const filesToCheck = [];

	for (let i = 0; i < argv.length; i += 1) {
		const arg = argv[i];
		if (arg === '--test-report' && argv[i + 1]) {
			testReportPath = argv[i + 1];
			i += 1;
		} else if (arg === '--files' && argv[i + 1]) {
			for (const f of argv[i + 1].split(',')) {
				const trimmed = f.trim();
				if (trimmed) filesToCheck.push(trimmed);
			}
			i += 1;
		}
	}

	const reportResult = validateTestReport(testReportPath);
	const fileErrors = scanFilesForViolations(filesToCheck);
	const errors = [...reportResult.errors, ...fileErrors];

	return {
		passed: errors.length === 0,
		errors,
		summary: {
			totalTests: reportResult.totalTests,
			passedTests: reportResult.passedTests,
			failedTests: reportResult.failedTests,
			skippedTests: reportResult.skippedTests,
			checkedFiles: filesToCheck.length,
		},
	};
}

// CLI entrypoint
const isDirectRun =
	process.argv[1] &&
	path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isDirectRun) {
	const result = runVerification(process.argv.slice(2));
	if (result.passed) {
		console.log(
			`PASSED: PR evidence gate verified (${result.summary.passedTests}/${result.summary.totalTests} tests passed, 0 failed, 0 skipped, ${result.summary.checkedFiles} files scanned).`,
		);
		process.exit(0);
	} else {
		console.error('FAILED: PR evidence gate rejected with violations:');
		for (const err of result.errors) {
			console.error(`  - ${err}`);
		}
		process.exit(1);
	}
}
