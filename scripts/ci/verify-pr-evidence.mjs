#!/usr/bin/env node
/**
 * Fail-closed PR Evidence & Production-Readiness Verification Gate for nrj8n.
 *
 * Usage:
 *   node scripts/ci/verify-pr-evidence.mjs --test-report <vitest-report.json> (--diff <diff.patch> | --files <file1,file2,...>)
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
import { fileURLToPath } from 'node:url';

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

const FORBIDDEN_ROUTE_MEMORY_MAP_REGEX = /\bnew\s+Map\s*[<(]/;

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

	if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
		return {
			errors: ['Test report must be a JSON object.'],
			totalTests: 0,
			passedTests: 0,
			failedTests: 0,
			skippedTests: 0,
		};
	}
	const readCount = (name, optional = false) => {
		const value = parsed[name] === undefined && optional ? 0 : parsed[name];
		if (!Number.isSafeInteger(value) || value < 0) {
			errors.push(`Invalid non-negative integer test count: ${name}.`);
			return 0;
		}
		return value;
	};
	const totalTests = readCount('numTotalTests');
	const passedTests = readCount('numPassedTests');
	const failedTests = readCount('numFailedTests');
	const pendingTests = readCount('numPendingTests', true);
	const todoTests = readCount('numTodoTests', true);

	let assertionCount = 0;
	let passedAssertions = 0;
	let skippedAssertions = 0;
	if (!Array.isArray(parsed.testResults) || parsed.testResults.length === 0) {
		errors.push('Test report contains no suite assertion evidence.');
	} else {
		for (const suite of parsed.testResults) {
			if (!suite || typeof suite !== 'object' || suite.status !== 'passed') {
				errors.push('Test report contains a non-passing or invalid suite.');
			}
			if (!Array.isArray(suite?.assertionResults) || suite.assertionResults.length === 0) {
				errors.push('Test suite is missing assertion evidence.');
				continue;
			}
			for (const assertion of suite.assertionResults) {
				assertionCount += 1;
				switch (assertion?.status) {
					case 'passed':
						passedAssertions += 1;
						break;
					case 'pending':
					case 'todo':
					case 'skipped':
					case 'disabled':
						skippedAssertions += 1;
						break;
					default:
						errors.push('Test report contains a failed or unrecognized assertion result.');
				}
			}
		}
	}
	if (assertionCount !== totalTests || passedAssertions !== passedTests) {
		errors.push('Test report totals disagree with individual assertion evidence.');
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
		if (!rawPath || !fs.existsSync(rawPath) || !fs.statSync(rawPath).isFile()) {
			errors.push(`Scan target is missing or not a file: ${rawPath || '(empty)'}.`);
			continue;
		}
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
	const argumentErrors = [];

	for (let i = 0; i < argv.length; i += 1) {
		const arg = argv[i];
		const value = argv[i + 1];
		if (!['--test-report', '--files', '--diff'].includes(arg) || !value || value.startsWith('--')) {
			argumentErrors.push(`Unknown or incomplete verification argument: ${arg}.`);
			continue;
		}
		i += 1;
		if (arg === '--test-report') {
			if (testReportPath) argumentErrors.push('Multiple test report paths are not permitted.');
			testReportPath = value;
		} else if (arg === '--files') {
			for (const f of value.split(',')) {
				const trimmed = f.trim();
				if (trimmed) filesToCheck.push(trimmed);
				else argumentErrors.push('Empty scan target in --files.');
			}
		} else {
			try {
				const diff = fs.readFileSync(value, 'utf8');
				let found = false;
				let inFileHeader = false;
				for (const line of diff.split(/\r?\n/)) {
					if (line.startsWith('diff --git ')) {
						inFileHeader = true;
						continue;
					}
					if (!inFileHeader || !line.startsWith('+++ ')) continue;
					inFileHeader = false;
					if (line === '+++ /dev/null') continue;
					if (!line.startsWith('+++ b/')) {
						argumentErrors.push('Unsupported git diff path; supply explicit --files instead.');
						continue;
					}
					const relativePath = line.slice(6);
					const resolvedPath = path.resolve(process.cwd(), relativePath);
					const fromRoot = path.relative(process.cwd(), resolvedPath);
					if (
						!relativePath ||
						fromRoot.startsWith('..' + path.sep) ||
						path.isAbsolute(fromRoot) ||
						fromRoot === '..'
					) {
						argumentErrors.push('Diff scan target escapes the repository root.');
						continue;
					}
					filesToCheck.push(resolvedPath);
					found = true;
				}
				if (!found)
					argumentErrors.push('Diff has no scannable changed files; supply explicit --files.');
			} catch (err) {
				argumentErrors.push(
					`Unable to read diff: ${err instanceof Error ? err.message : String(err)}.`,
				);
			}
		}
	}
	const uniqueFiles = [...new Set(filesToCheck)];
	if (uniqueFiles.length === 0) argumentErrors.push('At least one changed file must be scanned.');
	const reportResult = validateTestReport(testReportPath);
	const fileErrors = scanFilesForViolations(uniqueFiles);
	const errors = [...argumentErrors, ...reportResult.errors, ...fileErrors];

	return {
		passed: errors.length === 0,
		errors,
		summary: {
			totalTests: reportResult.totalTests,
			passedTests: reportResult.passedTests,
			failedTests: reportResult.failedTests,
			skippedTests: reportResult.skippedTests,
			checkedFiles: uniqueFiles.length,
		},
	};
}

// CLI entrypoint
const isDirectRun =
	process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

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
