import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export type CiConclusion =
	| 'success'
	| 'failure'
	| 'skipped'
	| 'cancelled'
	| 'timed_out'
	| 'neutral'
	| 'action_required'
	| 'startup_failure'
	| 'stale'
	| 'runner_failure';
export interface CiJobEvidence {
	name: string;
	jobId: string;
	status: 'queued' | 'in_progress' | 'completed';
	conclusion: CiConclusion | null;
}
export interface CiTestEvidence {
	reportId: string;
	kind: 'contract' | 'load' | 'regression' | 'e2e' | 'idor';
	artifactDigest: string;
	total: number;
	passed: number;
	failed: number;
	skipped: number;
	latencySamplesMs: number[];
}
export interface CiRunEvidence {
	tenantId: string;
	repositoryRef: string;
	headSha: string;
	runId: string;
	attempt: number;
	workflowRef: string;
	startedAtMs: number;
	completedAtMs: number | null;
	workflowConclusion?: CiConclusion | null;
	workflowPinDigest?: string;
	policyDigest?: string;
	artifactBundleDigest?: string;
	jobs: CiJobEvidence[];
	reports: CiTestEvidence[];
	keyId: string;
}
export interface CiGatePolicy {
	policyId: string;
	revision: string;
	workflowRef: string;
	requiredJobs: string[];
	requiredReports: Array<{ reportId: string; kind: CiTestEvidence['kind'] }>;
	maxRuntimeMs: number;
	maxLoadP95Ms: number;
}
const hex = (s: unknown, n = 64) =>
	typeof s === 'string' && s.length === n && /^[a-f0-9]+$/.test(s);
const ref = (s: unknown) =>
	typeof s === 'string' &&
	s.length > 0 &&
	s.length <= 256 &&
	!Array.from(s).some((ch) => ch.charCodeAt(0) < 32);
const int = (n: unknown, max = 10000000) =>
	typeof n === 'number' && Number.isSafeInteger(n) && n >= 0 && n <= max;
export const ciDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
const conclusions: CiConclusion[] = [
	'success',
	'failure',
	'skipped',
	'cancelled',
	'timed_out',
	'neutral',
	'action_required',
	'startup_failure',
	'stale',
	'runner_failure',
];
function validateEvidenceKeys(r: CiRunEvidence) {
	if (
		Object.keys(r).sort().join(',') !==
		[
			'tenantId',
			'repositoryRef',
			'headSha',
			'runId',
			'attempt',
			'workflowRef',
			'startedAtMs',
			'completedAtMs',
			'jobs',
			'reports',
			'keyId',
			...(Object.hasOwn(r, 'workflowConclusion') ? ['workflowConclusion'] : []),
			...(Object.hasOwn(r, 'workflowPinDigest') ? ['workflowPinDigest'] : []),
			...(Object.hasOwn(r, 'policyDigest') ? ['policyDigest'] : []),
			...(Object.hasOwn(r, 'artifactBundleDigest') ? ['artifactBundleDigest'] : []),
		]
			.sort()
			.join(',')
	)
		throw Error('Invalid CI evidence scope.');
}

function validateEvidenceScope(r: CiRunEvidence) {
	if (
		![r.tenantId, r.repositoryRef, r.runId, r.workflowRef, r.keyId].every(ref) ||
		!hex(r.headSha, 40) ||
		!int(r.attempt, 1000) ||
		r.attempt < 1 ||
		!int(r.startedAtMs, Number.MAX_SAFE_INTEGER) ||
		r.startedAtMs < 1 ||
		(r.completedAtMs !== null &&
			(!int(r.completedAtMs, Number.MAX_SAFE_INTEGER) || r.completedAtMs < r.startedAtMs)) ||
		(Object.hasOwn(r, 'workflowConclusion') &&
			(r.completedAtMs === null
				? r.workflowConclusion !== null
				: !conclusions.includes(r.workflowConclusion as CiConclusion))) ||
		(Object.hasOwn(r, 'workflowPinDigest') && !hex(r.workflowPinDigest)) ||
		(Object.hasOwn(r, 'policyDigest') && !hex(r.policyDigest)) ||
		(Object.hasOwn(r, 'artifactBundleDigest') && !hex(r.artifactBundleDigest)) ||
		!Array.isArray(r.jobs) ||
		r.jobs.length > 200 ||
		!Array.isArray(r.reports) ||
		r.reports.length > 100
	)
		throw Error('Invalid CI evidence scope.');
}

function validated(r: CiRunEvidence) {
	validateEvidenceKeys(r);
	validateEvidenceScope(r);
	validateJobs(r.jobs);
	validateReports(r.reports);
}
function validateJobs(jobs: CiJobEvidence[]) {
	const ids = new Set<string>(),
		names = new Set<string>();
	for (const j of jobs) {
		if (
			Object.keys(j).sort().join(',') !== 'conclusion,jobId,name,status' ||
			!ref(j.name) ||
			!ref(j.jobId) ||
			ids.has(j.jobId) ||
			names.has(j.name) ||
			!['queued', 'in_progress', 'completed'].includes(j.status) ||
			(j.status === 'completed'
				? !conclusions.includes(j.conclusion as CiConclusion)
				: j.conclusion !== null)
		)
			throw Error('Invalid or duplicate CI job.');
		ids.add(j.jobId);
		names.add(j.name);
	}
}
function validateReports(items: CiTestEvidence[]) {
	const reports = new Set<string>();
	for (const t of items) {
		if (
			Object.keys(t).sort().join(',') !==
				[
					'artifactDigest',
					'failed',
					'kind',
					'latencySamplesMs',
					'passed',
					'reportId',
					'skipped',
					'total',
				]
					.sort()
					.join(',') ||
			!ref(t.reportId) ||
			reports.has(t.reportId) ||
			!hex(t.artifactDigest) ||
			!['contract', 'load', 'regression', 'e2e', 'idor'].includes(t.kind) ||
			![t.total, t.passed, t.failed, t.skipped].every((x) => int(x)) ||
			t.total < 1 ||
			t.total !== t.passed + t.failed + t.skipped ||
			!Array.isArray(t.latencySamplesMs) ||
			t.latencySamplesMs.length > 5000 ||
			t.latencySamplesMs.some((ms) => !Number.isFinite(ms) || ms < 0 || ms > 3600000)
		)
			throw Error('Invalid or duplicate CI report.');
		reports.add(t.reportId);
	}
}
function bytes(r: CiRunEvidence) {
	validated(r);
	return Buffer.from(canonicalNrj8nJson(['nrj8n-f15-hosted-run-v1', r]));
}
export function signCiEvidence(r: CiRunEvidence, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid CI signer.');
	return sign(null, bytes(r), key).toString('hex');
}
export function verifyCiEvidence(
	r: CiRunEvidence,
	scope: Pick<CiRunEvidence, 'tenantId' | 'repositoryRef' | 'headSha' | 'runId'>,
	signature: string,
	key: KeyObject,
) {
	if (
		Object.keys(scope).some((k) => r[k as keyof typeof scope] !== scope[k as keyof typeof scope]) ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, bytes(r), key, Buffer.from(signature, 'hex'))
	)
		throw Error('CI evidence signature or exact head mismatch.');
}
function validatePolicy(policy: CiGatePolicy, r: CiRunEvidence) {
	if (
		![policy.policyId, policy.revision, policy.workflowRef].every(ref) ||
		policy.workflowRef !== r.workflowRef ||
		!policy.requiredJobs.length ||
		!policy.requiredReports.length ||
		policy.requiredJobs.length > 200 ||
		policy.requiredReports.length > 100 ||
		new Set(policy.requiredJobs).size !== policy.requiredJobs.length ||
		new Set(policy.requiredReports.map((x) => x.reportId)).size !== policy.requiredReports.length ||
		!policy.requiredJobs.every(ref) ||
		!policy.requiredReports.every(
			(x) => ref(x.reportId) && ['contract', 'load', 'regression', 'e2e', 'idor'].includes(x.kind),
		) ||
		!int(policy.maxRuntimeMs, 86400000) ||
		policy.maxRuntimeMs < 1 ||
		!Number.isFinite(policy.maxLoadP95Ms) ||
		policy.maxLoadP95Ms <= 0
	)
		throw Error('CI gate policy invalid.');
}
export function evaluateCiGate(policy: CiGatePolicy, r: CiRunEvidence) {
	validated(r);
	validatePolicy(policy, r);
	const failures: string[] = [],
		waiting: string[] = [],
		jobs = new Map(r.jobs.map((j) => [j.name, j])),
		reports = new Map(r.reports.map((t) => [t.reportId, t]));
	for (const name of policy.requiredJobs) {
		const j = jobs.get(name);
		if (!j || j.status !== 'completed') waiting.push('job:' + name);
		else if (j.conclusion !== 'success') failures.push('job:' + name + ':' + j.conclusion);
	}
	let passedTests = 0,
		failedTests = 0,
		skippedTests = 0,
		loadP95Ms: number | null = null;
	for (const requirement of policy.requiredReports) {
		const id = requirement.reportId,
			report = reports.get(id);
		if (!report) {
			waiting.push('report:' + id);
			continue;
		}
		if (report.kind !== requirement.kind) {
			failures.push('report:' + id + ':kind_mismatch');
			continue;
		}
		passedTests += report.passed;
		failedTests += report.failed;
		skippedTests += report.skipped;
		if (report.failed || report.skipped || report.passed !== report.total)
			failures.push('report:' + id + ':incomplete_or_failed');
		if (report.kind === 'load') {
			if (!report.latencySamplesMs.length) {
				failures.push('load:' + id + ':missing_samples');
				continue;
			}
			const values = [...report.latencySamplesMs].sort((a, b) => a - b),
				p95 = values[Math.ceil(values.length * 0.95) - 1];
			loadP95Ms = Math.max(loadP95Ms ?? 0, p95);
			if (p95 > policy.maxLoadP95Ms) failures.push('load:' + id + ':p95_budget');
		}
	}
	const durationMs = r.completedAtMs === null ? null : r.completedAtMs - r.startedAtMs;
	if (durationMs === null) waiting.push('workflow:running');
	else if (durationMs > policy.maxRuntimeMs) failures.push('workflow:runtime_budget');
	if (
		r.workflowConclusion !== undefined &&
		r.workflowConclusion !== null &&
		r.workflowConclusion !== 'success'
	)
		failures.push('workflow:conclusion:' + r.workflowConclusion);
	if (r.workflowConclusion !== undefined && r.completedAtMs !== null && waiting.length)
		failures.push('workflow:completed_with_missing_evidence');
	const status = failures.length ? 'failed' : waiting.length ? 'pending' : 'passed';
	return {
		status,
		gatePassed: status === 'passed',
		failures,
		waiting,
		passedTests,
		failedTests,
		skippedTests,
		loadP95Ms,
		durationMs,
	};
}
