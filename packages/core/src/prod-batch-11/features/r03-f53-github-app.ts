import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { GitOpsArtifactFormat } from './r03-f53-artifact-codec';

const Sha = z.string().regex(/^[a-f0-9]{40}$/),
	Repo = z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/);
const Ref = z
	.string()
	.regex(/^[A-Za-z0-9._/-]{1,180}$/)
	.refine(
		(s) =>
			!s.includes('..') &&
			!s.includes('//') &&
			!s.startsWith('-') &&
			!s.startsWith('/') &&
			!s.endsWith('/') &&
			s.split('/').every((part) => !part.startsWith('.') && !part.endsWith('.lock')),
	);
const Path = z.string().regex(/^workflows\/[A-Za-z0-9_-]{1,160}\.(yaml|ts)$/);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
export const GitProviderProfileSchema = z
	.object({
		repository: Repo,
		baseBranch: Ref,
		previewPrefix: Ref,
		artifactPath: Path,
		format: z.enum(['yaml', 'typescript']),
		requiredApprovals: z.number().int().min(1).max(10),
		requesterProviderId: z.number().int().positive(),
		allowedReviewerIds: z.array(z.number().int().positive()).min(1).max(100),
		requiredChecks: z
			.array(
				z.object({ name: z.string().min(1).max(128), appId: z.number().int().positive() }).strict(),
			)
			.min(1)
			.max(30)
			.refine((checks) => checks.some((c) => c.name === 'NRJ8N Ephemeral Workflow Preview')),
	})
	.strict();
export type GitProviderProfile = z.infer<typeof GitProviderProfileSchema>;
export type GitPreviewIntent = {
	operationId: string;
	repository: string;
	baseBranch: string;
	previewBranch: string;
	baseCommit: string;
	artifactPath: string;
	artifactDigest: string;
	format: GitOpsArtifactFormat;
};
export type GitPreviewReceipt = {
	operationId: string;
	repository: string;
	baseBranch: string;
	previewBranch: string;
	baseCommit: string;
	headCommit: string;
	artifactDigest: string;
	pullNumber: number;
	pullUrl: string;
	authorId: number;
};
export type GitReviewEvidence = {
	repository: string;
	pullNumber: number;
	baseCommit: string;
	headCommit: string;
	artifactDigest: string;
	approvedReviewerIds: number[];
	requiredChecks: Array<{ name: string; appId: number; success: boolean }>;
	approved: boolean;
	observedAtMs: number;
};
export class GitProviderError extends Error {
	constructor(
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'GitProviderError';
	}
}
const unavailable = () =>
	new GitProviderError('GIT_PROVIDER_UNAVAILABLE', 'Native Git provider unavailable.');
const conflict = () =>
	new GitProviderError('GIT_PROVIDER_CONFLICT', 'Native Git branch or PR evidence changed.');
const User = z.object({ id: z.number().int().positive() }).passthrough(),
	Commit = z
		.object({
			sha: Sha,
			tree: z.object({ sha: Sha }),
			parents: z.array(z.object({ sha: Sha })),
			message: z.string(),
		})
		.passthrough(),
	RefObject = z.object({ object: z.object({ sha: Sha }) }).passthrough();
const pullNumberKey = 'number' as const;
const Pull = z
	.object({
		[pullNumberKey]: z.number().int().positive(),
		html_url: z.string().url(),
		state: z.enum(['open', 'closed']),
		draft: z.boolean(),
		body: z.string().nullable(),
		user: User,
		head: z.object({ ref: z.string(), sha: Sha, repo: z.object({ full_name: Repo }) }),
		base: z.object({ ref: z.string(), sha: Sha, repo: z.object({ full_name: Repo }) }),
	})
	.passthrough();
const Review = z
	.object({
		id: z.number().int().positive(),
		user: User,
		state: z.string(),
		commit_id: Sha.nullable(),
		submitted_at: z.string().nullable(),
	})
	.passthrough();
const Check = z
	.object({
		name: z.string(),
		status: z.string(),
		conclusion: z.string().nullable(),
		head_sha: Sha,
		app: z.object({ id: z.number().int().positive() }).passthrough(),
	})
	.passthrough();
const Hash = (value: Buffer) => createHash('sha256').update(value).digest('hex');
const encodeRef = (s: string) => s.split('/').map(encodeURIComponent).join('/');
export function previewBranchFor(profile: GitProviderProfile, operationId: string) {
	GitProviderProfileSchema.parse(profile);
	Digest.parse(operationId);
	const branch = profile.previewPrefix + '/nrj8n-' + operationId.slice(0, 32);
	Ref.parse(branch);
	if (branch === profile.baseBranch || profile.previewPrefix === profile.baseBranch)
		throw conflict();
	return branch;
}
function sameRepo(a: string, b: string) {
	return a.toLowerCase() === b.toLowerCase();
}
function validateIntent(profile: GitProviderProfile, i: GitPreviewIntent) {
	if (
		i.repository !== profile.repository ||
		i.baseBranch !== profile.baseBranch ||
		i.previewBranch !== previewBranchFor(profile, i.operationId) ||
		i.artifactPath !== profile.artifactPath ||
		i.format !== profile.format
	)
		throw conflict();
	Sha.parse(i.baseCommit);
	Digest.parse(i.artifactDigest);
	return i;
}
function pullMarker(operationId: string) {
	return '<!-- nrj8n-gitops-preview:' + operationId + ' -->';
}
/** GitHub REST App installation-token adapter. URLs are fixed GitHub API paths
 * for a trusted repository profile; no caller URL, shell command or force update.
 * It creates a new exact-child preview branch and PR, never merges it. */
export class GitHubAppGitOpsAdapter {
	private readonly profile: GitProviderProfile;
	constructor(
		profile: GitProviderProfile,
		private readonly token: () => Promise<string | null>,
		private readonly transport: typeof fetch = fetch,
	) {
		this.profile = GitProviderProfileSchema.parse(profile);
		if (
			new Set(profile.allowedReviewerIds).size !== profile.allowedReviewerIds.length ||
			new Set(profile.requiredChecks.map((c) => c.name + ':' + c.appId)).size !==
				profile.requiredChecks.length ||
			profile.requiredApprovals >
				profile.allowedReviewerIds.filter((id) => id !== profile.requesterProviderId).length ||
			!profile.artifactPath.endsWith(profile.format === 'yaml' ? '.yaml' : '.ts')
		)
			throw conflict();
	}
	private async request(method: 'GET' | 'POST', suffix: string, body?: unknown, missing = false) {
		const token = await this.token();
		if (
			!token ||
			token.length > 8192 ||
			Array.from(token).some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)
		)
			throw unavailable();
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 10000);
		try {
			const url =
				'https://api.github.com/repos/' +
				this.profile.repository.split('/').map(encodeURIComponent).join('/') +
				suffix;
			const response = await this.transport(url, {
				method,
				headers: {
					'Cache-Control': 'no-store',
					Authorization: 'Bearer ' + token,
					Accept: 'application/vnd.github+json',
					'X-GitHub-Api-Version': '2022-11-28',
					...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
				},
				body: body === undefined ? undefined : JSON.stringify(body),
				redirect: 'error',
				signal: controller.signal,
			});
			if (response.status === 404 && missing) {
				await response.body?.cancel();
				return null;
			}
			if (response.status === 409 || response.status === 422) {
				await response.body?.cancel();
				throw conflict();
			}
			if (!response.ok || !response.body) throw unavailable();
			if (response.headers.get('link')?.includes('rel="next"'))
				throw new GitProviderError(
					'GIT_PROVIDER_INCOMPLETE',
					'Provider result exceeds complete bounded evidence.',
				);
			const reader = response.body.getReader(),
				chunks: Uint8Array[] = [];
			let size = 0;
			try {
				for (;;) {
					const item = await reader.read();
					if (item.done) break;
					size += item.value.byteLength;
					if (size > 2 * 1024 * 1024) {
						await reader.cancel();
						throw unavailable();
					}
					chunks.push(item.value);
				}
			} finally {
				reader.releaseLock();
			}
			return JSON.parse(
				new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
			) as unknown;
		} catch (error) {
			if (error instanceof GitProviderError) throw error;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async baseHead() {
		const r = RefObject.parse(
			await this.request('GET', '/git/ref/heads/' + encodeRef(this.profile.baseBranch)),
		);
		return r.object.sha;
	}
	private async branch(i: GitPreviewIntent) {
		const value = await this.request(
			'GET',
			'/git/ref/heads/' + encodeRef(i.previewBranch),
			undefined,
			true,
		);
		return value === null ? null : RefObject.parse(value).object.sha;
	}
	async readArtifact(commit: string) {
		Sha.parse(commit);
		const value = z
			.object({
				type: z.literal('file'),
				encoding: z.literal('base64'),
				content: z.string().max(1500000),
				size: z.number().int().min(1).max(1048576),
			})
			.passthrough()
			.parse(
				await this.request(
					'GET',
					'/contents/' +
						encodeRef(this.profile.artifactPath) +
						'?ref=' +
						encodeURIComponent(commit),
				),
			);
		const compact = value.content.replace(/\r?\n/g, ''),
			bytes = Buffer.from(compact, 'base64');
		if (bytes.length !== value.size || bytes.toString('base64') !== compact) throw conflict();
		return {
			artifact: new TextDecoder('utf-8', { fatal: true }).decode(bytes),
			artifactDigest: Hash(bytes),
		};
	}
	private async verifiedBranch(i: GitPreviewIntent, headCommit: string) {
		const commit = Commit.parse(await this.request('GET', '/git/commits/' + headCommit));
		if (
			commit.sha !== headCommit ||
			commit.parents.length !== 1 ||
			commit.parents[0].sha !== i.baseCommit ||
			!commit.message.includes('NRJ8N preview ' + i.operationId)
		)
			throw conflict();
		const artifact = await this.readArtifact(headCommit);
		if (artifact.artifactDigest !== i.artifactDigest) throw conflict();
	}
	private async findPull(i: GitPreviewIntent) {
		const owner = this.profile.repository.split('/')[0],
			query = new URLSearchParams({
				state: 'all',
				head: owner + ':' + i.previewBranch,
				base: i.baseBranch,
				per_page: '100',
			});
		const pulls = z
			.array(Pull)
			.max(100)
			.parse(await this.request('GET', '/pulls?' + query.toString()));
		if (pulls.length > 1) throw conflict();
		return pulls[0] ?? null;
	}
	private receipt(i: GitPreviewIntent, head: string, p: z.infer<typeof Pull>): GitPreviewReceipt {
		const url = new URL(p.html_url);
		if (
			p.state !== 'open' ||
			p.head.sha !== head ||
			p.head.ref !== i.previewBranch ||
			p.base.ref !== i.baseBranch ||
			p.base.sha !== i.baseCommit ||
			!sameRepo(p.head.repo.full_name, i.repository) ||
			!sameRepo(p.base.repo.full_name, i.repository) ||
			!p.body?.includes(pullMarker(i.operationId)) ||
			url.origin !== 'https://github.com' ||
			url.pathname.toLowerCase() !== '/' + i.repository.toLowerCase() + '/pull/' + p.number
		)
			throw conflict();
		return {
			operationId: i.operationId,
			repository: i.repository,
			baseBranch: i.baseBranch,
			previewBranch: i.previewBranch,
			baseCommit: i.baseCommit,
			headCommit: head,
			artifactDigest: i.artifactDigest,
			pullNumber: p.number,
			pullUrl: p.html_url,
			authorId: p.user.id,
		};
	}
	async lookupPreview(
		i: GitPreviewIntent,
	): Promise<
		| { state: 'absent' }
		| { state: 'partial'; headCommit: string }
		| { state: 'found'; receipt: GitPreviewReceipt }
	> {
		validateIntent(this.profile, i);
		// Verify configured repository/base is accessible before a missing branch
		// can mean absence rather than a hidden unauthorized repository.
		if ((await this.baseHead()) !== i.baseCommit) throw conflict();
		const branch = await this.branch(i);
		if (branch === null) return { state: 'absent' };
		await this.verifiedBranch(i, branch);
		const pull = await this.findPull(i);
		return pull
			? { state: 'found', receipt: this.receipt(i, branch, pull) }
			: { state: 'partial', headCommit: branch };
	}
	async createPreview(i: GitPreviewIntent, artifact: string): Promise<GitPreviewReceipt> {
		validateIntent(this.profile, i);
		const bytes = Buffer.from(artifact, 'utf8');
		if (bytes.length > 1048576 || Hash(bytes) !== i.artifactDigest) throw conflict();
		const existing = await this.lookupPreview(i);
		if (existing.state === 'found') return existing.receipt;
		let head: string;
		if (existing.state === 'partial') head = existing.headCommit;
		else {
			const base = Commit.parse(await this.request('GET', '/git/commits/' + i.baseCommit));
			if (base.sha !== i.baseCommit) throw conflict();
			const blob = z
				.object({ sha: Sha })
				.passthrough()
				.parse(
					await this.request('POST', '/git/blobs', {
						content: bytes.toString('base64'),
						encoding: 'base64',
					}),
				);
			const expectedBlob = createHash('sha1')
				.update('blob ' + bytes.length + '\0', 'utf8')
				.update(bytes)
				.digest('hex');
			if (blob.sha !== expectedBlob) throw conflict();
			const tree = z
				.object({ sha: Sha })
				.passthrough()
				.parse(
					await this.request('POST', '/git/trees', {
						base_tree: base.tree.sha,
						tree: [{ path: i.artifactPath, mode: '100644', type: 'blob', sha: blob.sha }],
					}),
				);
			const created = z
				.object({ sha: Sha })
				.passthrough()
				.parse(
					await this.request('POST', '/git/commits', {
						message: 'NRJ8N preview ' + i.operationId,
						tree: tree.sha,
						parents: [i.baseCommit],
					}),
				);
			head = created.sha;
			// Do not update an existing branch, especially not with force.
			await this.request('POST', '/git/refs', { ref: 'refs/heads/' + i.previewBranch, sha: head });
			await this.verifiedBranch(i, head);
		}
		if ((await this.baseHead()) !== i.baseCommit || (await this.branch(i)) !== head)
			throw conflict();
		const opened = Pull.parse(
			await this.request('POST', '/pulls', {
				title: 'NRJ8N workflow preview ' + i.operationId.slice(0, 12),
				head: i.previewBranch,
				base: i.baseBranch,
				body:
					'Generated workflow artifact preview. Review and required checks are mandatory.\n\n' +
					pullMarker(i.operationId),
				draft: false,
			}),
		);
		return this.receipt(i, head, opened);
	}
	async readPullArtifact(i: GitPreviewIntent, expected: GitPreviewReceipt) {
		validateIntent(this.profile, i);
		const p = Pull.parse(await this.request('GET', '/pulls/' + expected.pullNumber));
		if (
			p.state !== 'open' ||
			p.number !== expected.pullNumber ||
			p.head.ref !== i.previewBranch ||
			p.base.ref !== i.baseBranch ||
			p.base.sha !== i.baseCommit ||
			!sameRepo(p.head.repo.full_name, i.repository) ||
			!sameRepo(p.base.repo.full_name, i.repository) ||
			!p.body?.includes(pullMarker(i.operationId)) ||
			(await this.branch(i)) !== p.head.sha ||
			(await this.baseHead()) !== i.baseCommit
		)
			throw conflict();
		const value = await this.readArtifact(p.head.sha);
		if ((await this.branch(i)) !== p.head.sha) throw conflict();
		return { ...value, headCommit: p.head.sha };
	}
	async review(i: GitPreviewIntent, expected: GitPreviewReceipt): Promise<GitReviewEvidence> {
		validateIntent(this.profile, i);
		const p = Pull.parse(await this.request('GET', '/pulls/' + expected.pullNumber)),
			receipt = this.receipt(i, expected.headCommit, p);
		if (
			p.draft ||
			receipt.pullNumber !== expected.pullNumber ||
			(await this.baseHead()) !== i.baseCommit ||
			(await this.branch(i)) !== expected.headCommit
		)
			throw conflict();
		await this.verifiedBranch(i, expected.headCommit);
		const reviews = z
			.array(Review)
			.max(100)
			.parse(await this.request('GET', '/pulls/' + p.number + '/reviews?per_page=100'));
		// Only latest decisive review per reviewer; comments do not supersede approval.
		const latest = new Map<number, z.infer<typeof Review>>();
		for (const r of reviews.sort((a, b) => a.id - b.id))
			if (['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(r.state))
				latest.set(r.user.id, r);
		const permitted = new Set(this.profile.allowedReviewerIds),
			approvedReviewerIds = [...latest.values()]
				.filter(
					(r) =>
						r.state === 'APPROVED' &&
						r.commit_id === expected.headCommit &&
						r.user.id !== this.profile.requesterProviderId &&
						r.user.id !== p.user.id &&
						permitted.has(r.user.id),
				)
				.map((r) => r.user.id)
				.sort((a, b) => a - b);
		const changesRequested = [...latest.values()].some(
			(r) =>
				r.state === 'CHANGES_REQUESTED' &&
				r.commit_id === expected.headCommit &&
				permitted.has(r.user.id),
		);
		const checkResponse = z
			.object({ total_count: z.number().int().nonnegative(), check_runs: z.array(Check).max(100) })
			.passthrough()
			.parse(
				await this.request(
					'GET',
					'/commits/' + expected.headCommit + '/check-runs?per_page=100&filter=latest',
				),
			);
		if (checkResponse.total_count !== checkResponse.check_runs.length)
			throw new GitProviderError('GIT_PROVIDER_INCOMPLETE', 'Required check evidence incomplete.');
		const requiredChecks = this.profile.requiredChecks.map((required) => {
			const checks = checkResponse.check_runs.filter(
				(c) =>
					c.name === required.name &&
					c.app.id === required.appId &&
					c.head_sha === expected.headCommit,
			);
			return {
				...required,
				success:
					checks.length === 1 &&
					checks[0].status === 'completed' &&
					checks[0].conclusion === 'success',
			};
		});
		if ((await this.baseHead()) !== i.baseCommit || (await this.branch(i)) !== expected.headCommit)
			throw conflict();
		return {
			repository: i.repository,
			pullNumber: p.number,
			baseCommit: i.baseCommit,
			headCommit: expected.headCommit,
			artifactDigest: i.artifactDigest,
			approvedReviewerIds,
			requiredChecks,
			approved:
				!changesRequested &&
				approvedReviewerIds.length >= this.profile.requiredApprovals &&
				requiredChecks.every((c) => c.success),
			observedAtMs: Date.now(),
		};
	}
}
