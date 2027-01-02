import { createTeamProject, createWorkflow, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { ErrorReporter, serializeGitOpsArtifact, type GitProviderProfile } from 'n8n-core';
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = ['NRJ8N_GITOPS_AUTHORITY', 'F53_TEST_F05_TOKEN', 'F53_TEST_GIT_TOKEN'] as const,
	original = new Map(envs.map((k) => [k, process.env[k]]));
function canonical(v: unknown): string {
	if (v === null || typeof v !== 'object') return JSON.stringify(v);
	if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
	const r = v as Record<string, unknown>;
	return (
		'{' +
		Object.keys(r)
			.sort()
			.map((k) => JSON.stringify(k) + ':' + canonical(r[k]))
			.join(',') +
		'}'
	);
}
const digest = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex'),
	keyId = (k: KeyObject) =>
		createHash('sha256')
			.update(k.export({ format: 'der', type: 'spki' }))
			.digest('hex');
const keyRecord = (k: KeyObject) => ({
	keyId: keyId(k),
	pem: k.export({ format: 'pem', type: 'spki' }).toString(),
	expiresAtMs: Date.now() + 3600000,
});
beforeEach(async () => {
	for (const k of envs) delete process.env[k];
	await testDb.truncate(['WorkflowEntity', 'User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	for (const k of envs) {
		const v = original.get(k);
		if (v === undefined) delete process.env[k];
		else process.env[k] = v;
	}
});
describe('F53 actual native workflow preview and scoped GitOps workers', () => {
	test('uses only signed F05 revisions and exact GitHub preview/checks, queues but never claims canonical deployment', async () => {
		await createOwner();
		const [member, stranger] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, member),
			workflow = await createWorkflow({}, project),
			p = { tenantId: project.id, actorId: member.id },
			scope = { workspaceId: project.id, workflowId: workflow.id },
			root = '/api/v2/nrj8n/gitops-workflow-as-code',
			path = root + '/' + project.id + '/' + workflow.id,
			agent = server.authAgentFor(member, { noRest: true });
		const profile: GitProviderProfile = {
			repository: 'team/workflows',
			baseBranch: 'main',
			previewPrefix: 'previews',
			artifactPath: 'workflows/flow.yaml',
			format: 'yaml',
			requiredApprovals: 2,
			requesterProviderId: 1,
			allowedReviewerIds: [2, 3],
			requiredChecks: [{ name: 'NRJ8N Ephemeral Workflow Preview', appId: 20 }],
		};
		const definitions = [
			{
				id: workflow.id,
				name: 'Workflow',
				nodes: [{ id: 'a', name: 'A', type: 'native', parameters: { version: 1 } }],
				connections: {},
			},
			{
				id: workflow.id,
				name: 'Workflow',
				nodes: [{ id: 'a', name: 'A', type: 'native', parameters: { version: 2 } }],
				connections: {},
			},
		];
		const revisionKey = generateKeyPairSync('ed25519'),
			bridgeKey = generateKeyPairSync('ed25519');
		const makeRevision = (
			definition: (typeof definitions)[number],
			parentDigest: string,
			semver: string,
			id: string,
		) => {
			const contentDigest = serializeGitOpsArtifact(definition, 'yaml').contentDigest,
				manifest = {
					tenantId: project.id,
					createdBy: member.id,
					workflowId: workflow.id,
					branch: 'main',
					semver,
					parentDigest,
					contentDigest,
					policyEvidenceDigest: 'd'.repeat(64),
					keyId: keyId(revisionKey.publicKey),
				};
			const material = Buffer.from(
				JSON.stringify([
					'nrj8n-gitops-ed25519-v1',
					manifest.tenantId,
					manifest.createdBy,
					manifest.workflowId,
					manifest.branch,
					manifest.semver,
					manifest.parentDigest,
					manifest.contentDigest,
					manifest.policyEvidenceDigest,
					manifest.keyId,
				]),
			);
			return {
				revisionId: id,
				revisionDigest: createHash('sha256').update(material).digest('hex'),
				manifest,
				commitSignatureHex: sign(null, material, revisionKey.privateKey).toString('hex'),
				definition,
			};
		};
		const baseRevision = makeRevision(definitions[0], '0'.repeat(64), '1.0.0', 'revision-base'),
			targetRevision = makeRevision(
				definitions[1],
				baseRevision.revisionDigest,
				'1.0.1',
				'revision-target',
			);
		const input = {
			workspaceId: project.id,
			workflowId: workflow.id,
			profileRef: 'git-profile',
			baseRevisionDigest: baseRevision.revisionDigest,
			targetRevisionDigest: targetRevision.revisionDigest,
		};
		const request = { idempotencyKey: 'preview-one', input };
		expect((await agent.post(path).send(request)).status).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		process.env.F53_TEST_F05_TOKEN = 'f05-fixture-credential-'.repeat(3);
		process.env.F53_TEST_GIT_TOKEN = 'git-fixture-installation-'.repeat(3);
		const grants = ['preview', 'read', 'promote', 'import'],
			config = () =>
				JSON.stringify({
					canonicalBase: 'https://canonical.example.test/bridge',
					canonicalCredentialEnv: 'F53_TEST_F05_TOKEN',
					revisionKeys: [keyRecord(revisionKey.publicKey)],
					bridgeKeys: [keyRecord(bridgeKey.publicKey)],
					profiles: [
						{
							tenantId: project.id,
							workspaceId: project.id,
							workflowId: workflow.id,
							actorId: member.id,
							profileRef: 'git-profile',
							githubInstallationTokenEnv: 'F53_TEST_GIT_TOKEN',
							profile,
						},
					],
					grants: [
						{
							tenantId: project.id,
							workspaceId: project.id,
							workflowId: workflow.id,
							actorId: member.id,
							actions: grants,
						},
					],
				});
		process.env.NRJ8N_GITOPS_AUTHORITY = config();
		const serialized = serializeGitOpsArtifact(definitions[1], 'yaml'),
			bytes = Buffer.from(serialized.artifact, 'utf8'),
			blobSha = createHash('sha1')
				.update('blob ' + bytes.length + '\0', 'utf8')
				.update(bytes)
				.digest('hex'),
			base = '1'.repeat(40),
			head = '2'.repeat(40),
			tree = '3'.repeat(40);
		let forged = true,
			previewBranch = '',
			operationId = '',
			branch = false,
			pull = false,
			reviewApp = 20,
			refCreates = 0,
			pullCreates = 0,
			queuedPromotions = 0;
		const candidate = () => ({
			number: 7,
			html_url: 'https://github.com/team/workflows/pull/7',
			state: 'open',
			draft: false,
			body: '<!-- nrj8n-gitops-preview:' + operationId + ' -->',
			user: { id: 1 },
			head: { ref: previewBranch, sha: head, repo: { full_name: profile.repository } },
			base: { ref: 'main', sha: base, repo: { full_name: profile.repository } },
		});
		const signed = (purpose: string, body: Record<string, unknown>) => ({
			body,
			signature: sign(null, Buffer.from(canonical([purpose, body])), bridgeKey.privateKey).toString(
				'hex',
			),
		});
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const u = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url),
				method = init?.method ?? 'GET',
				out = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status });
			expect(init?.redirect).toBe('error');
			let result: unknown;
			if (u.hostname === 'canonical.example.test') {
				if (typeof init?.body !== 'string') throw Error('Expected canonical JSON.');
				const raw = JSON.parse(init.body) as Record<string, unknown>;
				expect(raw.principal).toEqual(p);
				expect(raw.scope).toEqual(scope);
				if (u.pathname.endsWith('/revision/read')) {
					const revision =
						raw.revisionDigest === baseRevision.revisionDigest ? baseRevision : targetRevision;
					result = forged ? { ...revision, commitSignatureHex: '0'.repeat(128) } : revision;
				} else if (u.pathname.endsWith('/export/authorize'))
					result = signed('f53-export-decision-v1', {
						...p,
						...scope,
						revisionDigest: raw.revisionDigest,
						contentDigest: raw.contentDigest,
						repository: raw.repository,
						artifactPath: raw.artifactPath,
						allowed: true,
						expiresAtMs: Date.now() + 60000,
						keyId: keyId(bridgeKey.publicKey),
					});
				else if (u.pathname.endsWith('/promotion/queue')) {
					const r = raw.request as {
						operationRef: string;
						revisionId: string;
						revisionDigest: string;
						expectedActiveDigest: string | null;
						reviewDigest: string;
						review: { approved: boolean; headCommit: string; requiredChecks: unknown };
					};
					expect(r.revisionDigest).toBe(targetRevision.revisionDigest);
					expect(r.review.approved).toBe(true);
					expect(r.review.headCommit).toBe(head);
					expect(r.review.requiredChecks).toEqual([
						{ name: 'NRJ8N Ephemeral Workflow Preview', appId: 20, success: true },
					]);
					queuedPromotions++;
					const rd = digest({
						operationRef: r.operationRef,
						revisionId: r.revisionId,
						revisionDigest: r.revisionDigest,
						expectedActiveDigest: r.expectedActiveDigest,
						reviewDigest: r.reviewDigest,
					});
					result = signed('f53-canonical-promotion-v1', {
						...p,
						...scope,
						operationRef: r.operationRef,
						requestDigest: rd,
						promotionId: 'canonical-promotion-id',
						revisionDigest: r.revisionDigest,
						status: 'queued',
						keyId: keyId(bridgeKey.publicKey),
					});
				} else throw Error('Unexpected F05 bridge call ' + u.pathname);
				return await Promise.resolve(out(result));
			}
			expect(u.origin).toBe('https://api.github.com');
			const pathname = u.pathname.replace('/repos/team/workflows', ''),
				payload =
					typeof init?.body === 'string'
						? (JSON.parse(init.body) as Record<string, unknown>)
						: undefined;
			if (pathname === '/git/ref/heads/main') result = { object: { sha: base } };
			else if (pathname === '/git/ref/heads/' + previewBranch)
				return await Promise.resolve(branch ? out({ object: { sha: head } }) : out({}, 404));
			else if (pathname === '/git/commits/' + base)
				result = { sha: base, tree: { sha: tree }, parents: [], message: 'base' };
			else if (pathname === '/git/commits/' + head)
				result = {
					sha: head,
					tree: { sha: tree },
					parents: [{ sha: base }],
					message: 'NRJ8N preview ' + operationId,
				};
			else if (pathname === '/git/blobs' && method === 'POST') {
				expect(payload).toEqual({ content: bytes.toString('base64'), encoding: 'base64' });
				result = { sha: blobSha };
			} else if (pathname === '/git/trees' && method === 'POST') {
				expect(payload?.base_tree).toBe(tree);
				result = { sha: tree };
			} else if (pathname === '/git/commits' && method === 'POST') {
				expect(payload?.parents).toEqual([base]);
				operationId = String(payload?.message).replace('NRJ8N preview ', '');
				expect(operationId).toMatch(/^[a-f0-9]{64}$/);
				result = { sha: head };
			} else if (pathname === '/git/refs' && method === 'POST') {
				expect(payload).toEqual({ ref: 'refs/heads/' + previewBranch, sha: head });
				branch = true;
				refCreates++;
				result = { ok: true };
			} else if (pathname === '/contents/workflows/flow.yaml')
				result = {
					type: 'file',
					encoding: 'base64',
					content: bytes.toString('base64'),
					size: bytes.length,
				};
			else if (pathname === '/pulls' && method === 'GET') result = pull ? [candidate()] : [];
			else if (pathname === '/pulls' && method === 'POST') {
				expect(payload?.head).toBe(previewBranch);
				pull = true;
				pullCreates++;
				result = candidate();
			} else if (pathname === '/pulls/7') result = candidate();
			else if (pathname === '/pulls/7/reviews')
				result = [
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
						commit_id: head,
						submitted_at: '2027-01-01T00:00:00Z',
					},
				];
			else if (pathname === '/commits/' + head + '/check-runs')
				result = {
					total_count: 1,
					check_runs: [
						{
							name: 'NRJ8N Ephemeral Workflow Preview',
							status: 'completed',
							conclusion: 'success',
							head_sha: head,
							app: { id: reviewApp },
						},
					],
				};
			else throw Error('Unexpected GitHub fixture ' + method + ' ' + pathname);
			return await Promise.resolve(out(result));
		});
		expect((await agent.post(path).send(request)).status).toBe(403);
		forged = false;
		const errors = vi.spyOn(Container.get(ErrorReporter), 'error'),
			diagnostic = (body: unknown) =>
				JSON.stringify({
					body,
					errors: errors.mock.calls.map(([e]) => (e instanceof Error ? e.stack : String(e))),
				});
		const made = await agent.post(path).send(request);
		expect(made.status, diagnostic(made.body)).toBe(200);
		const id = made.body.data.result.id as string;
		previewBranch = made.body.data.result.previewBranch as string;
		const workerPath = root + '/workers/' + project.id + '/dispatch';
		expect((await agent.post(workerPath + '/preview').send({})).status).toBe(403);
		grants.push('worker');
		process.env.NRJ8N_GITOPS_AUTHORITY = config();
		const opened = await agent.post(workerPath + '/preview').send({});
		expect(opened.status, diagnostic(opened.body)).toBe(200);
		expect(opened.body.data).toEqual({ id, status: 'preview_open' });
		expect(refCreates).toBe(1);
		expect(pullCreates).toBe(1);
		const preview = await agent.get(path + '/' + id);
		expect(preview.body.data).toMatchObject({
			status: 'preview_open',
			version: 2,
			receipt: { pullNumber: 7, headCommit: head },
		});
		expect(
			(await server.authAgentFor(stranger, { noRest: true }).get(path + '/' + id)).status,
		).toBe(403);
		const promotion = {
			action: 'request-promotion',
			idempotencyKey: 'promotion-one',
			input: { version: 2, expectedActiveDigest: null, action: 'request-promotion' },
		};
		reviewApp = 99;
		expect((await agent.post(path + '/' + id).send(promotion)).status).toBe(409);
		reviewApp = 20;
		const requested = await agent.post(path + '/' + id).send(promotion);
		expect(requested.status, diagnostic(requested.body)).toBe(200);
		expect(requested.body.data.result.status).toBe('promotion_requested');
		const queued = await agent.post(workerPath + '/promotion').send({});
		expect(queued.status, diagnostic(queued.body)).toBe(200);
		expect(queued.body.data).toEqual({ id, status: 'promotion_queued' });
		expect(queuedPromotions).toBe(1);
		expect((await agent.get(path + '/' + id)).body.data).toMatchObject({
			status: 'promotion_queued',
			promotion: { status: 'queued', promotionId: 'canonical-promotion-id' },
		});
	}, 60000);
});
