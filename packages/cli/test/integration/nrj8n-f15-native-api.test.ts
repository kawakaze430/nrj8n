import { createTeamProject, linkUserToProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { strToU8, zipSync } from 'fflate';
import { vi } from 'vitest';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-ci-regression'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
const hash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');

describe('F15 mounted exact-head GitHub evidence acquisition', () => {
	test('reads trusted workflow, exact run attempt and ZIP digest; rejects forged head, artifact and failed overall run', async () => {
		const owner = await createOwner(),
			other = await createMember(),
			project = await createTeamProject(undefined, owner);
		await linkUserToProject(other, project, 'project:admin');
		const path = '/api/v2/nrj8n/automated-contract-load-regression-ci-suite/' + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const repo = 'fixture/repo',
			head = 'a'.repeat(40),
			checkout = 'b'.repeat(40),
			base = 'c'.repeat(40),
			runId = '12345',
			attempt = 2;
		const input = { repositoryRef: repo, headSha: head, runId, policyId: 'gate' };
		const capture = async (key: string, run: unknown = input) =>
			await actor.post(path).set('Idempotency-Key', key).send({ schemaVersion: 1, run });
		expect((await server.restlessAgent.get(path + '?repositoryRef=' + repo)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await capture('sqlite')).status).toBe(503);
			return;
		}
		const workflowPath = '.github/workflows/ci-pull-requests.yml',
			files = [
				workflowPath,
				'scripts/nrj8n-f15-evidence-report.mjs',
				'scripts/nrj8n-contract-drift.mjs',
				'scripts/nrj8n-contract-drift-core.mjs',
				'scripts/nrj8n-contract-drift.test.mjs',
				'packages/cli/test/integration/nrj8n-f15.api.test.ts',
			];
		const pins = files.map((path) => ({ path, sha256: hash(Buffer.from('trusted:' + path)) }));
		const signer = generateKeyPairSync('ed25519');
		vi.stubEnv(
			'NRJ8N_F15_SIGNING_TEST',
			signer.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
		);
		vi.stubEnv('NRJ8N_F15_GITHUB_TEST', 'fixture-github-read-token');
		const requiredJobs = [
			'Real PostgreSQL host API integration',
			'Required standalone verification',
		];
		vi.stubEnv(
			'NRJ8N_F15_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{
						tenantId: project.id,
						keyId: 'local-ci',
						signingKeyEnv: 'NRJ8N_F15_SIGNING_TEST',
						repositories: [
							{
								repositoryRef: repo,
								repositoryId: '12',
								workflowId: '88',
								workflowPath,
								tokenEnv: 'NRJ8N_F15_GITHUB_TEST',
								pins,
								policyId: 'gate',
								requiredJobs,
								requiredReports: [
									{ reportId: 'contract-drift', kind: 'contract' },
									{ reportId: 'postgres-regression', kind: 'regression' },
									{ reportId: 'native-load', kind: 'load' },
									{ reportId: 'native-idor', kind: 'idor' },
								],
								maxRuntimeMs: 480000,
								maxLoadP95Ms: 1000,
							},
						],
						grants: [
							{ actorId: owner.id, repositories: [repo], actions: ['capture', 'read', 'archive'] },
						],
					},
				],
			}),
		);
		const manifest = {
			schemaVersion: 1,
			headSha: head,
			checkoutSha: checkout,
			runId,
			attempt,
			reports: [
				{
					reportId: 'contract-drift',
					kind: 'contract',
					artifactDigest: '1'.repeat(64),
					total: 3,
					passed: 3,
					failed: 0,
					skipped: 0,
					latencySamplesMs: [],
				},
				{
					reportId: 'postgres-regression',
					kind: 'regression',
					artifactDigest: '2'.repeat(64),
					total: 4,
					passed: 4,
					failed: 0,
					skipped: 0,
					latencySamplesMs: [],
				},
				{
					reportId: 'native-load',
					kind: 'load',
					artifactDigest: '3'.repeat(64),
					total: 50,
					passed: 50,
					failed: 0,
					skipped: 0,
					latencySamplesMs: Array.from({ length: 50 }, (_, i) => i + 1),
				},
				{
					reportId: 'native-idor',
					kind: 'idor',
					artifactDigest: '4'.repeat(64),
					total: 28,
					passed: 28,
					failed: 0,
					skipped: 0,
					latencySamplesMs: [],
				},
			],
		};
		const archive = zipSync({ 'nrj8n-ci-evidence.json': strToU8(JSON.stringify(manifest)) }),
			archiveHash = hash(archive);
		const start = new Date(Date.now() - 2000).toISOString(),
			end = new Date(Date.now() - 1000).toISOString();
		let conclusion = 'success',
			wrongHead = false,
			tamperArtifact = false,
			wrongPin = false,
			missingArtifact = false;
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (source, init) => {
			const u = new URL(
					typeof source === 'string' ? source : source instanceof URL ? source.href : source.url,
				),
				headers = new Headers(init?.headers);
			if (u.hostname !== 'api.github.com') {
				expect(u.hostname).toBe('artifact-fixture.blob.core.windows.net');
				expect(headers.has('Authorization')).toBe(false);
				expect(init?.redirect).toBe('error');
				const bytes = tamperArtifact ? new Uint8Array(archive.length) : archive;
				return new Response(new Uint8Array(bytes));
			}
			expect(headers.get('Authorization')).toBe('Bearer fixture-github-read-token');
			expect(init?.method).toBe('GET');
			expect(u.pathname.startsWith('/repos/' + repo + '/')).toBe(true);
			const endpoint = u.pathname.slice(('/repos/' + repo).length);
			let result: unknown;
			if (endpoint.startsWith('/contents/')) {
				const path = endpoint.slice('/contents/'.length),
					bytes = Buffer.from((wrongPin ? 'changed:' : 'trusted:') + path);
				expect([head, checkout]).toContain(u.searchParams.get('ref'));
				result = {
					type: 'file',
					path,
					encoding: 'base64',
					content: bytes.toString('base64'),
					size: bytes.length,
				};
			} else if (endpoint === '/commits/' + checkout) {
				result = { sha: checkout, parents: [{ sha: base }, { sha: head }] };
			} else if (endpoint.endsWith('/jobs')) {
				expect(endpoint).toBe('/actions/runs/' + runId + '/attempts/' + attempt + '/jobs');
				result = {
					total_count: 2,
					jobs: requiredJobs.map((name, i) => ({
						id: 100 + i,
						run_id: Number(runId),
						run_attempt: attempt,
						head_sha: head,
						name,
						status: 'completed',
						conclusion: 'success',
						started_at: start,
						completed_at: end,
					})),
				};
			} else if (endpoint.endsWith('/artifacts')) {
				result = {
					total_count: missingArtifact ? 0 : 1,
					artifacts: missingArtifact
						? []
						: [
								{
									id: 99,
									name: 'nrj8n-f15-evidence-' + runId + '-' + attempt,
									expired: false,
									size_in_bytes: archive.length,
									digest: 'sha256:' + archiveHash,
									workflow_run: {
										id: Number(runId),
										repository_id: 12,
										head_repository_id: 12,
										head_sha: head,
									},
								},
							],
				};
			} else if (endpoint === '/actions/artifacts/99/zip') {
				expect(init?.redirect).toBe('manual');
				return new Response(null, {
					status: 302,
					headers: {
						location: 'https://artifact-fixture.blob.core.windows.net/archive?sig=fixture',
					},
				});
			} else {
				expect(endpoint).toBe('/actions/runs/' + runId);
				result = {
					id: Number(runId),
					run_attempt: attempt,
					workflow_id: 88,
					path: workflowPath,
					head_sha: wrongHead ? 'd'.repeat(40) : head,
					repository: { id: 12, full_name: repo },
					head_repository: { id: 12, full_name: repo },
					status: 'completed',
					conclusion,
					event: 'pull_request',
					created_at: start,
					run_started_at: start,
					updated_at: end,
					pull_requests: [
						{ head: { sha: head, repo: { id: 12 } }, base: { sha: base, repo: { id: 12 } } },
					],
				};
			}
			return new Response(JSON.stringify(result));
		});
		expect((await capture('forged-count', { ...input, passedTests: 100 })).status).toBe(400);
		const green = await capture('green');
		expect(green.status).toBe(201);
		expect(green.body.data).toMatchObject({
			headSha: head,
			runId,
			attempt,
			evaluation: { status: 'passed', gatePassed: true, passedTests: 85, loadP95Ms: 48 },
		});
		const id = String(green.body.data.id);
		expect((await stranger.get(path + '/' + id)).status).toBe(403);
		expect((await capture('same-by-new-key')).body.data.id).toBe(id);
		conclusion = 'failure';
		expect((await capture('failed')).body.data.evaluation).toMatchObject({
			status: 'failed',
			gatePassed: false,
			failures: ['workflow:conclusion:failure'],
		});
		conclusion = 'success';
		missingArtifact = true;
		expect((await capture('missing')).body.data.evaluation).toMatchObject({
			status: 'failed',
			gatePassed: false,
		});
		missingArtifact = false;
		wrongHead = true;
		expect((await capture('head')).status).toBe(409);
		wrongHead = false;
		wrongPin = true;
		expect((await capture('pin')).status).toBe(409);
		wrongPin = false;
		tamperArtifact = true;
		expect((await capture('artifact')).status).toBe(409);
		tamperArtifact = false;
		const archiveResult = await actor
			.patch(path + '/' + id)
			.set('Idempotency-Key', 'archive')
			.send({ schemaVersion: 1, change: { version: 1, action: 'archive' } });
		expect(archiveResult.body.data).toMatchObject({
			archived: true,
			evaluation: { gatePassed: true },
		});
		expect((await actor.get(path).query({ repositoryRef: repo })).body.data.items).toHaveLength(3);
	}, 90000);
});
