import { createHash } from 'node:crypto';
import {
	serializeGitOpsArtifact,
	parseGitOpsArtifact,
} from '../../../prod-batch-11/features/r03-f53-artifact-codec';
import {
	GitHubAppGitOpsAdapter,
	previewBranchFor,
	type GitPreviewIntent,
	type GitProviderProfile,
} from '../../../prod-batch-11/features/r03-f53-github-app';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-11/features/r03-f53-gitops-workflow';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F53 (gitops-workflow) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000015300-CreateNrj8nR03F53Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_gitops_workflow_branches_f53');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-11/features/r03-f53-gitops-workflow.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F53 lossless workflow and actual GitHub adapter evidence', () => {
	it('retains native settings, connection order, node credentials and data; refuses executable TypeScript and YAML aliases', () => {
		const source = {
			id: 'flow',
			name: 'Review',
			active: false,
			nodes: [
				{
					id: 'a',
					name: 'A',
					type: 'native',
					parameters: { message: 'line 1\nline 2', items: [null, true, 2] },
					credentials: { test: { id: 'credential-ref' } },
					position: [0, 0],
				},
				{ id: 'b', name: 'B', type: 'native', parameters: {}, position: [1, 1] },
			],
			connections: { A: { main: [[{ node: 'B', type: 'main', index: 0 }]] } },
			settings: { executionOrder: 'v1' },
			meta: { review: true },
		};
		for (const format of ['yaml', 'typescript'] as const) {
			const encoded = serializeGitOpsArtifact(source, format),
				decoded = parseGitOpsArtifact(encoded.artifact, format);
			expect(decoded.definition).toEqual(source);
			expect(decoded.contentDigest).toBe(encoded.contentDigest);
		}
		expect(() =>
			parseGitOpsArtifact('export default (()=>alert(1))() as const\n', 'typescript'),
		).toThrow();
		expect(() =>
			parseGitOpsArtifact('"nodes": &alias []\n"connections": *alias\n', 'yaml'),
		).toThrow();
	});
	it('opens only a new exact-child preview branch, recovers an acknowledged PR and rejects forged or stale reviews/check apps', async () => {
		const profile: GitProviderProfile = {
			repository: 'team/workflows',
			baseBranch: 'main',
			previewPrefix: 'previews',
			artifactPath: 'workflows/flow.yaml',
			format: 'yaml',
			requiredApprovals: 2,
			requesterProviderId: 1,
			allowedReviewerIds: [2, 3, 4],
			requiredChecks: [{ name: 'NRJ8N Ephemeral Workflow Preview', appId: 20 }],
		};
		const format = serializeGitOpsArtifact(
				{
					id: 'flow',
					nodes: [{ id: 'a', name: 'A', type: 'native', parameters: {} }],
					connections: {},
				},
				'yaml',
			),
			base = '1'.repeat(40),
			head = '2'.repeat(40),
			tree = '3'.repeat(40),
			operationId = 'a'.repeat(64),
			previewBranch = previewBranchFor(profile, operationId);
		const intent: GitPreviewIntent = {
			operationId,
			repository: profile.repository,
			baseBranch: 'main',
			previewBranch,
			baseCommit: base,
			artifactPath: profile.artifactPath,
			artifactDigest: format.artifactDigest,
			format: 'yaml',
		};
		const bytes = Buffer.from(format.artifact, 'utf8'),
			blobSha = createHash('sha1')
				.update('blob ' + bytes.length + '\0', 'utf8')
				.update(bytes)
				.digest('hex');
		let branch = false,
			pr = false,
			appId = 20,
			stale = false,
			blocked = false,
			refCreates = 0,
			pullCreates = 0,
			loseAck = true;
		const candidate = {
			number: 7,
			html_url: 'https://github.com/team/workflows/pull/7',
			state: 'open',
			draft: false,
			body: '<!-- nrj8n-gitops-preview:' + operationId + ' -->',
			user: { id: 1 },
			head: { ref: previewBranch, sha: head, repo: { full_name: profile.repository } },
			base: { ref: 'main', sha: base, repo: { full_name: profile.repository } },
		};
		const out = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status });
		const reviewResponse = async (path: string) => {
			if (path === '/pulls/7') return await Promise.resolve(out(candidate));
			if (path === '/pulls/7/reviews')
				return await Promise.resolve(
					out([
						{
							id: 1,
							user: { id: 2 },
							state: 'APPROVED',
							commit_id: head,
							submitted_at: '2027-01-01T00:00:00Z',
						},
						{
							id: 2,
							user: { id: 3 },
							state: 'APPROVED',
							commit_id: stale ? base : head,
							submitted_at: '2027-01-01T00:00:00Z',
						},
						...(blocked
							? [
									{
										id: 3,
										user: { id: 4 },
										state: 'CHANGES_REQUESTED',
										commit_id: head,
										submitted_at: '2027-01-01T00:00:00Z',
									},
								]
							: []),
					]),
				);
			if (path === '/commits/' + head + '/check-runs')
				return await Promise.resolve(
					out({
						total_count: 1,
						check_runs: [
							{
								name: 'NRJ8N Ephemeral Workflow Preview',
								status: 'completed',
								conclusion: 'success',
								head_sha: head,
								app: { id: appId },
							},
						],
					}),
				);
			return undefined;
		};
		const parseBody = (body: RequestInit['body']) => {
			if (body !== undefined && body !== null && typeof body !== 'string')
				throw Error('Expected Git API JSON request body.');
			return typeof body === 'string' && body
				? (JSON.parse(body) as Record<string, unknown>)
				: undefined;
		};
		const gitReadResponse = (path: string) => {
			if (path === '/git/ref/heads/main') return out({ object: { sha: base } });
			if (path === '/git/ref/heads/' + previewBranch)
				return branch ? out({ object: { sha: head } }) : out({}, 404);
			if (path === '/git/commits/' + base)
				return out({ sha: base, tree: { sha: tree }, parents: [], message: 'base' });
			if (path === '/git/commits/' + head)
				return out({
					sha: head,
					tree: { sha: tree },
					parents: [{ sha: base }],
					message: 'NRJ8N preview ' + operationId,
				});
			return undefined;
		};
		const transport: typeof fetch = async (input, init) => {
			const url = new URL(
				typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
			);
			const path = url.pathname.replace('/repos/team/workflows', ''),
				method = init?.method ?? 'GET';
			const body = parseBody(init?.body);
			expect(url.origin).toBe('https://api.github.com');
			expect(init?.redirect).toBe('error');
			const read = gitReadResponse(path);
			if (read) return read;
			if (path === '/git/blobs' && method === 'POST') {
				expect(body).toEqual({ content: bytes.toString('base64'), encoding: 'base64' });
				return await Promise.resolve(out({ sha: blobSha }));
			}
			if (path === '/git/trees' && method === 'POST') {
				expect(body?.base_tree).toBe(tree);
				return await Promise.resolve(out({ sha: tree }));
			}
			if (path === '/git/commits' && method === 'POST') {
				expect(body?.parents).toEqual([base]);
				return await Promise.resolve(out({ sha: head }));
			}
			if (path === '/git/refs' && method === 'POST') {
				expect(body).toEqual({ ref: 'refs/heads/' + previewBranch, sha: head });
				branch = true;
				refCreates++;
				return await Promise.resolve(out({ ok: true }));
			}
			if (path === '/contents/workflows/flow.yaml')
				return await Promise.resolve(
					out({
						type: 'file',
						encoding: 'base64',
						content: bytes.toString('base64'),
						size: bytes.length,
					}),
				);
			if (path === '/pulls' && method === 'GET')
				return await Promise.resolve(out(pr ? [candidate] : []));
			if (path === '/pulls' && method === 'POST') {
				expect(body?.head).toBe(previewBranch);
				pr = true;
				pullCreates++;
				if (loseAck) {
					loseAck = false;
					throw Error('lost acknowledgement');
				}
				return await Promise.resolve(out(candidate));
			}
			const review = await reviewResponse(path);
			if (review) return review;
			throw Error('Unexpected Git API call ' + method + ' ' + path);
		};
		const adapter = new GitHubAppGitOpsAdapter(
			profile,
			async () => await Promise.resolve('test-token'),
			transport,
		);
		await expect(adapter.createPreview(intent, format.artifact)).rejects.toMatchObject({
			code: 'GIT_PROVIDER_UNAVAILABLE',
		});
		const existing = await adapter.createPreview(intent, format.artifact);
		expect(existing).toMatchObject({ headCommit: head, pullNumber: 7 });
		expect(refCreates).toBe(1);
		expect(pullCreates).toBe(1);
		expect((await adapter.review(intent, existing)).approved).toBe(true);
		stale = true;
		expect((await adapter.review(intent, existing)).approved).toBe(false);
		stale = false;
		appId = 99;
		expect((await adapter.review(intent, existing)).approved).toBe(false);
		appId = 20;
		blocked = true;
		expect((await adapter.review(intent, existing)).approved).toBe(false);
	});
});
