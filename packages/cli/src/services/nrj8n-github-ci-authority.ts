import { createHash, createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { unzipSync } from 'fflate';
import {
	CiRegressionError,
	ciDigest,
	signCiEvidence,
	type CiRegressionAuthority,
	type CiRunEvidence,
	type CiGatePolicy,
	type CiTestEvidence,
	type CiJobEvidence,
} from 'n8n-core';
import { z } from 'zod';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Repo = z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/);
const NumId = z.string().regex(/^[1-9][0-9]{0,24}$/);
const Sha = z.string().regex(/^[a-f0-9]{40}$/);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Path = z
	.string()
	.max(256)
	.regex(/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/)
	.refine((v) => !v.split('/').some((s) => s === '.' || s === '..'));
const Action = z.enum(['capture', 'read', 'archive']);
const JobStatus = z.enum(['queued', 'in_progress', 'completed', 'waiting', 'pending', 'requested']);
const Conclusion = z.enum([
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
]);
const ReportKind = z.enum(['contract', 'load', 'regression', 'e2e', 'idor']);
const RepoConfig = z
	.object({
		repositoryRef: Repo,
		repositoryId: NumId,
		workflowId: NumId,
		workflowPath: Path,
		tokenEnv: z.string().regex(/^NRJ8N_F15_GITHUB_[A-Z0-9_]{1,100}$/),
		pins: z
			.array(z.object({ path: Path, sha256: Digest }).strict())
			.min(5)
			.max(30),
		policyId: Ref,
		requiredJobs: z.array(z.string().min(1).max(256)).min(2).max(200),
		requiredReports: z
			.array(z.object({ reportId: Ref, kind: ReportKind }).strict())
			.min(4)
			.max(100),
		maxRuntimeMs: z.number().int().min(1).max(480000),
		maxLoadP95Ms: z.number().positive().max(5000),
	})
	.strict();
const Tenant = z
	.object({
		tenantId: Ref,
		keyId: Ref,
		signingKeyEnv: z.string().regex(/^NRJ8N_F15_SIGNING_[A-Z0-9_]{1,100}$/),
		historical: z
			.array(z.object({ keyId: Ref, publicKeyPem: z.string().min(1).max(512) }).strict())
			.max(30)
			.default([]),
		repositories: z.array(RepoConfig).min(1).max(20),
		grants: z
			.array(
				z
					.object({
						actorId: Ref,
						repositories: z.array(Repo).min(1).max(20),
						actions: z.array(Action).min(1).max(3),
					})
					.strict(),
			)
			.min(1)
			.max(200),
	})
	.strict();
const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(Tenant).min(1).max(50) })
	.strict();
type RepoBinding = z.infer<typeof RepoConfig>;
type TenantBinding = z.infer<typeof Tenant>;
const GhId = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const RepoInfo = z.object({ id: GhId, full_name: Repo });
const Run = z.object({
	id: GhId,
	run_attempt: z.number().int().min(1).max(1000),
	workflow_id: GhId,
	path: Path,
	head_sha: Sha,
	repository: RepoInfo,
	head_repository: RepoInfo,
	event: z.enum(['pull_request', 'merge_group', 'push', 'workflow_dispatch']),
	status: JobStatus,
	conclusion: Conclusion.nullable(),
	created_at: z.string(),
	run_started_at: z.string().nullable(),
	updated_at: z.string(),
	pull_requests: z
		.array(
			z.object({
				head: z.object({ sha: Sha, repo: z.object({ id: GhId }) }),
				base: z.object({ sha: Sha, repo: z.object({ id: GhId }) }),
			}),
		)
		.max(20),
});
const Job = z.object({
	id: GhId,
	run_id: GhId,
	run_attempt: z.number().int().min(1).max(1000),
	head_sha: Sha,
	name: z.string().min(1).max(256),
	status: JobStatus,
	conclusion: Conclusion.nullable(),
	started_at: z.string().nullable(),
	completed_at: z.string().nullable(),
});
const JobPage = z.object({
	total_count: z.number().int().min(0).max(200),
	jobs: z.array(Job).max(100),
});
const Artifact = z.object({
	id: GhId,
	name: z.string(),
	expired: z.boolean(),
	size_in_bytes: z
		.number()
		.int()
		.positive()
		.max(2 * 1024 * 1024),
	digest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
	workflow_run: z.object({
		id: GhId,
		repository_id: GhId,
		head_repository_id: GhId,
		head_sha: Sha,
	}),
});
const ArtifactPage = z.object({
	total_count: z.number().int().min(0).max(100),
	artifacts: z.array(Artifact).max(100),
});
const Report = z
	.object({
		reportId: Ref,
		kind: ReportKind,
		artifactDigest: Digest,
		total: z.number().int().min(1).max(10000000),
		passed: z.number().int().min(0).max(10000000),
		failed: z.number().int().min(0).max(10000000),
		skipped: z.number().int().min(0).max(10000000),
		latencySamplesMs: z.array(z.number().min(0).max(3600000)).max(5000),
	})
	.strict();
const Manifest = z
	.object({
		schemaVersion: z.literal(1),
		headSha: Sha,
		checkoutSha: Sha,
		runId: NumId,
		attempt: z.number().int().min(1).max(1000),
		reports: z.array(Report).min(1).max(100),
	})
	.strict();
const unavailable = () =>
	new CiRegressionError(503, 'CI_GITHUB_UNAVAILABLE', 'Authenticated GitHub evidence unavailable.');
const invalid = () =>
	new CiRegressionError(
		409,
		'CI_GITHUB_EVIDENCE_MISMATCH',
		'Hosted run, artifact or trusted workflow pin mismatch.',
	);
const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const mandatoryReports = {
	'contract-drift': 'contract',
	'postgres-regression': 'regression',
	'native-load': 'load',
	'native-idor': 'idor',
} as const;
const mandatoryFiles = [
	'scripts/nrj8n-f15-evidence-report.mjs',
	'scripts/nrj8n-contract-drift.mjs',
	'scripts/nrj8n-contract-drift-core.mjs',
	'scripts/nrj8n-contract-drift.test.mjs',
	'packages/cli/test/integration/nrj8n-f15.api.test.ts',
];
const mandatoryJobs = ['Real PostgreSQL host API integration', 'Required standalone verification'];
async function bytes(response: Response, limit: number) {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const part = await reader.read();
			if (part.done) break;
			size += part.value.byteLength;
			if (size > limit) {
				await reader.cancel();
				throw invalid();
			}
			chunks.push(part.value);
		}
		return Buffer.concat(chunks);
	} finally {
		reader.releaseLock();
	}
}
const time = (date: string) => {
	const n = Date.parse(date);
	if (!Number.isSafeInteger(n) || n < 1 || n > Date.now() + 300000) throw invalid();
	return n;
};
function policy(r: RepoBinding): CiGatePolicy {
	return {
		policyId: r.policyId,
		revision: ciDigest({
			workflowId: r.workflowId,
			workflowPath: r.workflowPath,
			pins: r.pins,
			requiredJobs: r.requiredJobs,
			requiredReports: r.requiredReports,
			maxRuntimeMs: r.maxRuntimeMs,
			maxLoadP95Ms: r.maxLoadP95Ms,
		}),
		workflowRef: r.workflowPath,
		requiredJobs: r.requiredJobs,
		requiredReports: r.requiredReports,
		maxRuntimeMs: r.maxRuntimeMs,
		maxLoadP95Ms: r.maxLoadP95Ms,
	};
}
function repoPath(r: RepoBinding) {
	return '/repos/' + r.repositoryRef.split('/').map(encodeURIComponent).join('/');
}
function unpack(zip: Buffer) {
	let files = 0;
	const unpacked = unzipSync(zip, {
		filter: (file) => {
			files++;
			return file.name === 'nrj8n-ci-evidence.json' && file.originalSize <= 1024 * 1024;
		},
	});
	const result = unpacked['nrj8n-ci-evidence.json'];
	if (files !== 1 || !result || result.length > 1024 * 1024 || Object.keys(unpacked).length !== 1)
		throw invalid();
	return Manifest.parse(JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(result)));
}

/** Native read-only GitHub evidence. Deployment pins trusted workflow/report producer
 * bytes, repo identity, workflow ID and signer. Never trusts caller-supplied counts,
 * branch aliases, arbitrary fetch URLs or an artifact from another attempt. */
export class GithubCiEvidenceAuthority implements CiRegressionAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly privateKeys = new Map<string, KeyObject>();
	private readonly publicKeys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 512 * 1024) throw unavailable();
		try {
			this.config = Config.parse(JSON.parse(raw) as unknown);
			const tenants = new Set<string>(),
				fingerprints = new Set<string>(),
				tokens = new Set<string>();
			for (const tenant of this.config.bindings) {
				const secretKey = this.secret(tenant.signingKeyEnv);
				if (
					tenants.has(tenant.tenantId) ||
					!secretKey ||
					Buffer.byteLength(secretKey, 'utf8') > 1024 ||
					new Set(tenant.repositories.map((r) => r.repositoryRef)).size !==
						tenant.repositories.length ||
					new Set(tenant.grants.map((g) => g.actorId)).size !== tenant.grants.length
				)
					throw invalid();
				tenants.add(tenant.tenantId);
				const privateKey = createPrivateKey(secretKey),
					publicKey = createPublicKey(privateKey),
					fingerprint = digest(publicKey.export({ type: 'spki', format: 'der' }));
				if (privateKey.asymmetricKeyType !== 'ed25519' || fingerprints.has(fingerprint))
					throw invalid();
				fingerprints.add(fingerprint);
				this.privateKeys.set(tenant.tenantId, privateKey);
				this.publicKeys.set(JSON.stringify([tenant.tenantId, tenant.keyId]), publicKey);
				for (const historical of tenant.historical) {
					const id = JSON.stringify([tenant.tenantId, historical.keyId]),
						key = createPublicKey(historical.publicKeyPem);
					if (this.publicKeys.has(id) || key.asymmetricKeyType !== 'ed25519') throw invalid();
					this.publicKeys.set(id, key);
				}
				for (const repo of tenant.repositories) {
					const token = this.secret(repo.tokenEnv);
					if (
						!token ||
						!/^[!-~]{16,8192}$/.test(token) ||
						tokens.has(token) ||
						new Set(repo.pins.map((pin) => pin.path)).size !== repo.pins.length ||
						![repo.workflowPath, ...mandatoryFiles].every((path) =>
							repo.pins.some((pin) => pin.path === path),
						) ||
						!mandatoryJobs.every((name) => repo.requiredJobs.includes(name)) ||
						!Object.entries(mandatoryReports).every(([reportId, kind]) =>
							repo.requiredReports.some((r) => r.reportId === reportId && r.kind === kind),
						)
					)
						throw invalid();
					tokens.add(token);
				}
			}
		} catch {
			throw unavailable();
		}
	}
	private tenant(id: string): TenantBinding {
		const t = this.config.bindings.find((x) => x.tenantId === id);
		if (!t) throw unavailable();
		return t;
	}
	private repository(p: { tenantId: string }, repo: string): RepoBinding {
		const r = this.tenant(p.tenantId).repositories.find((x) => x.repositoryRef === repo);
		if (!r) throw unavailable();
		return r;
	}
	authorize: CiRegressionAuthority['authorize'] = async (p, repo, action) =>
		await Promise.resolve(
			this.tenant(p.tenantId).grants.some(
				(g) =>
					g.actorId === p.actorId && g.repositories.includes(repo) && g.actions.includes(action),
			),
		);
	readPolicy: CiRegressionAuthority['readPolicy'] = async (p, repo, id) => {
		const r = this.repository(p, repo);
		return await Promise.resolve(id === r.policyId ? policy(r) : null);
	};
	resolveSigner: CiRegressionAuthority['resolveSigner'] = async (p, id) =>
		await Promise.resolve(this.publicKeys.get(JSON.stringify([p.tenantId, id])) ?? null);
	private async request<T>(repo: RepoBinding, path: string, schema: z.ZodType<T>): Promise<T> {
		const token = this.secret(repo.tokenEnv);
		if (!token || !/^[!-~]{16,8192}$/.test(token) || !path.startsWith(repoPath(repo) + '/'))
			throw unavailable();
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 10000);
		try {
			const response = await this.transport('https://api.github.com' + path, {
				method: 'GET',
				redirect: 'error',
				signal: controller.signal,
				headers: {
					Accept: 'application/vnd.github+json',
					Authorization: 'Bearer ' + token,
					'X-GitHub-Api-Version': '2022-11-28',
					'Cache-Control': 'no-store',
				},
			});
			if (!response.ok) throw unavailable();
			const raw = await bytes(response, 2 * 1024 * 1024);
			return schema.parse(JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(raw)));
		} finally {
			clearTimeout(timer);
		}
	}
	private async pins(repo: RepoBinding, sha: string) {
		for (const pin of repo.pins) {
			const file = await this.request(
				repo,
				repoPath(repo) +
					'/contents/' +
					pin.path.split('/').map(encodeURIComponent).join('/') +
					'?ref=' +
					sha,
				z.object({
					type: z.literal('file'),
					path: Path,
					encoding: z.literal('base64'),
					content: z.string().max(1500000),
					size: z
						.number()
						.int()
						.min(1)
						.max(1024 * 1024),
				}),
			);
			const buffer = Buffer.from(file.content.replace(/\s/g, ''), 'base64');
			if (file.path !== pin.path || buffer.length !== file.size || digest(buffer) !== pin.sha256)
				throw invalid();
		}
	}
	private async artifactBytes(repo: RepoBinding, id: number) {
		const token = this.secret(repo.tokenEnv);
		if (!token) throw unavailable();
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 15000);
		try {
			const first = await this.transport(
				'https://api.github.com' + repoPath(repo) + '/actions/artifacts/' + id + '/zip',
				{
					method: 'GET',
					redirect: 'manual',
					signal: controller.signal,
					headers: {
						Accept: 'application/vnd.github+json',
						Authorization: 'Bearer ' + token,
						'X-GitHub-Api-Version': '2022-11-28',
					},
				},
			);
			if (first.status !== 302) throw unavailable();
			const location = first.headers.get('location');
			if (!location) throw invalid();
			const uri = new URL(location);
			if (
				uri.protocol !== 'https:' ||
				uri.username ||
				uri.password ||
				uri.port ||
				!(
					uri.hostname.endsWith('.blob.core.windows.net') ||
					uri.hostname.endsWith('.actions.githubusercontent.com')
				) ||
				uri.hash
			)
				throw invalid();
			// Signed artifact storage URL only; never forward repository authorization.
			const response = await this.transport(uri.href, {
				method: 'GET',
				redirect: 'error',
				credentials: 'omit',
				signal: controller.signal,
			});
			if (!response.ok) throw unavailable();
			return await bytes(response, 2 * 1024 * 1024);
		} finally {
			clearTimeout(timer);
		}
	}
	private async verifyCheckout(repo: RepoBinding, run: z.infer<typeof Run>, checkout: string) {
		if (checkout === run.head_sha) return;
		if (run.event !== 'pull_request') throw invalid();
		const commit = await this.request(
			repo,
			repoPath(repo) + '/commits/' + checkout,
			z.object({ sha: Sha, parents: z.array(z.object({ sha: Sha })).length(2) }),
		);
		const parents = new Set(commit.parents.map((p) => p.sha));
		if (
			commit.sha !== checkout ||
			!parents.has(run.head_sha) ||
			!run.pull_requests.some(
				(pr) =>
					pr.head.sha === run.head_sha &&
					String(pr.head.repo.id) === repo.repositoryId &&
					String(pr.base.repo.id) === repo.repositoryId &&
					parents.has(pr.base.sha),
			)
		)
			throw invalid();
		await this.pins(repo, checkout);
	}
	async readRun(
		p: { tenantId: string; actorId: string },
		input: { repositoryRef: string; headSha: string; runId: string; policyId: string },
	) {
		const repo = this.repository(p, input.repositoryRef),
			tenant = this.tenant(p.tenantId);
		if (
			input.policyId !== repo.policyId ||
			!(await this.authorize(p, repo.repositoryRef, 'capture'))
		)
			throw invalid();
		const path = repoPath(repo) + '/actions/runs/' + NumId.parse(input.runId);
		const run = await this.request(repo, path, Run);
		if (
			String(run.id) !== input.runId ||
			run.head_sha !== input.headSha ||
			String(run.workflow_id) !== repo.workflowId ||
			run.path !== repo.workflowPath ||
			String(run.repository.id) !== repo.repositoryId ||
			String(run.head_repository.id) !== repo.repositoryId ||
			run.repository.full_name !== repo.repositoryRef ||
			run.head_repository.full_name !== repo.repositoryRef
		)
			throw invalid();
		await this.pins(repo, run.head_sha);
		const jobs: CiJobEvidence[] = [],
			completed: number[] = [];
		let expected = -1;
		for (let page = 1; page <= 2; page++) {
			const batch = await this.request(
				repo,
				path + '/attempts/' + run.run_attempt + '/jobs?per_page=100&page=' + page,
				JobPage,
			);
			if (expected !== -1 && expected !== batch.total_count) throw invalid();
			expected = batch.total_count;
			for (const job of batch.jobs) {
				if (
					job.run_id !== run.id ||
					job.run_attempt !== run.run_attempt ||
					job.head_sha !== run.head_sha
				)
					throw invalid();
				const status =
					job.status === 'completed'
						? 'completed'
						: job.status === 'in_progress'
							? 'in_progress'
							: 'queued';
				if (job.completed_at) completed.push(time(job.completed_at));
				jobs.push({ name: job.name, jobId: String(job.id), status, conclusion: job.conclusion });
			}
			if (jobs.length === expected) break;
		}
		if (jobs.length !== expected) throw invalid();
		const reports: CiTestEvidence[] = [];
		let artifactBundleDigest: string | undefined;
		const artifactName = 'nrj8n-f15-evidence-' + run.id + '-' + run.run_attempt;
		const page = await this.request(
			repo,
			path + '/artifacts?per_page=100&name=' + encodeURIComponent(artifactName),
			ArtifactPage,
		);
		const artifacts = page.artifacts.filter((a) => a.name === artifactName && !a.expired);
		if (artifacts.length > 1) throw invalid();
		if (artifacts[0]) {
			const a = artifacts[0];
			if (
				a.workflow_run.id !== run.id ||
				a.workflow_run.head_sha !== run.head_sha ||
				String(a.workflow_run.repository_id) !== repo.repositoryId ||
				String(a.workflow_run.head_repository_id) !== repo.repositoryId
			)
				throw invalid();
			const zip = await this.artifactBytes(repo, a.id);
			artifactBundleDigest = digest(zip);
			if (zip.length !== a.size_in_bytes || 'sha256:' + artifactBundleDigest !== a.digest)
				throw invalid();
			const manifest = unpack(zip);
			if (
				manifest.headSha !== run.head_sha ||
				manifest.runId !== input.runId ||
				manifest.attempt !== run.run_attempt
			)
				throw invalid();
			await this.verifyCheckout(repo, run, manifest.checkoutSha);
			if (
				new Set(manifest.reports.map((r) => r.reportId)).size !== manifest.reports.length ||
				!Object.entries(mandatoryReports).every(([id, kind]) =>
					manifest.reports.some((r) => r.reportId === id && r.kind === kind),
				) ||
				!manifest.reports.some(
					(r) => r.reportId === 'native-load' && r.total === 50 && r.latencySamplesMs.length === 50,
				) ||
				!manifest.reports.some((r) => r.reportId === 'native-idor' && r.total === 28)
			)
				throw invalid();
			reports.push(...manifest.reports);
		}
		const latest = await this.request(repo, path, Run);
		if (
			latest.run_attempt !== run.run_attempt ||
			latest.head_sha !== run.head_sha ||
			latest.status !== run.status ||
			latest.conclusion !== run.conclusion
		)
			throw invalid();
		const start = time(run.run_started_at ?? run.created_at),
			finished = run.status === 'completed';
		const evidence: CiRunEvidence = {
			tenantId: p.tenantId,
			repositoryRef: repo.repositoryRef,
			headSha: run.head_sha,
			runId: input.runId,
			attempt: run.run_attempt,
			workflowRef: repo.workflowPath,
			startedAtMs: start,
			completedAtMs: finished ? Math.max(time(run.updated_at), ...completed) : null,
			workflowConclusion: finished ? run.conclusion : null,
			workflowPinDigest: policy(repo).revision,
			policyDigest: ciDigest(policy(repo)),
			...(artifactBundleDigest ? { artifactBundleDigest } : {}),
			jobs,
			reports,
			keyId: tenant.keyId,
		};
		const privateKey = this.privateKeys.get(tenant.tenantId);
		if (!privateKey) throw unavailable();
		return { evidence, signature: signCiEvidence(evidence, privateKey) };
	}
}
