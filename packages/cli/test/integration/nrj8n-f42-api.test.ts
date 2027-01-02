import { createTeamProject, createWorkflow, testDb } from '@n8n/backend-test-utils';
import { DataSource, SharedWorkflowRepository } from '@n8n/db';
import { Container } from '@n8n/di';
import { ErrorReporter, canonicalNrj8nJson, type ReplayFrame } from 'n8n-core';
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = [
		'NRJ8N_F42_AUTHORITY',
		'F42_TEST_JOURNAL_TOKEN',
		'F42_TEST_TRACE_TOKEN',
		'F42_TEST_STORAGE_KEY',
	] as const,
	original = new Map(envs.map((n) => [n, process.env[n]]));
const digest = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const publicRecord = (key: KeyObject) => ({
	keyId: createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex'),
	pem: key.export({ format: 'pem', type: 'spki' }).toString(),
	expiresAtMs: Date.now() + 3600000,
});
beforeEach(async () => {
	for (const k of envs) delete process.env[k];
	await testDb.truncate(['WorkflowEntity', 'User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	for (const k of envs) {
		const value = original.get(k);
		if (value === undefined) delete process.env[k];
		else process.env[k] = value;
	}
});
describe('F42 authenticated deterministic replay of 50 journal-backed frames', () => {
	test('requires both independent signatures and exact checkpoint content, then replays only the encrypted cache', async () => {
		await createOwner();
		const [member, stranger] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, member),
			workflow = await createWorkflow({}, project),
			otherWorkflow = await createWorkflow({}, project);
		const principal = { tenantId: project.id, actorId: member.id },
			executionId = 'real-execution-42',
			revision = 'a'.repeat(64),
			planDigest = 'b'.repeat(64),
			journalDigest = 'c'.repeat(64),
			privateText = 'PRIVATE_PROMPT_OUTPUT';
		const root =
				'/api/v2/nrj8n/cached-llm-replay/' +
				project.id +
				'/' +
				workflow.id +
				'/' +
				executionId +
				'/snapshots',
			agent = server.authAgentFor(member, { noRest: true });
		expect(
			await Container.get(SharedWorkflowRepository).existsBy({
				projectId: project.id,
				workflowId: workflow.id,
			}),
		).toBe(true);
		const unconfigured = await agent.post(root).set('Idempotency-Key', 'unconfigured').send({});
		expect(
			unconfigured.status,
			JSON.stringify({ root, body: unconfigured.body, text: unconfigured.text?.slice(0, 500) }),
		).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const journal = generateKeyPairSync('ed25519'),
			traceSigner = generateKeyPairSync('ed25519');
		const journalRecord = publicRecord(journal.publicKey),
			traceRecord = publicRecord(traceSigner.publicKey);
		process.env.F42_TEST_JOURNAL_TOKEN = 'journal-fixture-token-'.repeat(3);
		process.env.F42_TEST_TRACE_TOKEN = 'trace-fixture-token-'.repeat(3);
		process.env.F42_TEST_STORAGE_KEY = randomBytes(32).toString('hex');
		process.env.NRJ8N_F42_AUTHORITY = JSON.stringify({
			journal: { base: 'https://f41.example.test/bridge', keys: [journalRecord] },
			trace: { base: 'https://r38.example.test/bridge', keys: [traceRecord] },
			tenants: [
				{
					tenantId: project.id,
					activeKeyId: 'key1',
					keys: [{ keyId: 'key1', secretEnv: 'F42_TEST_STORAGE_KEY' }],
				},
			],
			bindings: [
				{
					tenantId: project.id,
					workflowId: workflow.id,
					executionId,
					revision,
					planDigest,
					journalTokenEnv: 'F42_TEST_JOURNAL_TOKEN',
					traceTokenEnv: 'F42_TEST_TRACE_TOKEN',
					grants: [{ actorId: member.id, actions: ['capture', 'read', 'fork'] }],
				},
			],
		});
		const frames: ReplayFrame[] = Array.from({ length: 50 }, (_, i) => ({
			stepIndex: i,
			nodeId: 'node-' + i,
			kind: i % 2 ? 'tool' : 'llm',
			providerId: i % 2 ? 'tool:fixture' : 'model:fixture',
			request: { prompt: privateText, i },
			response: { answer: privateText, i },
		}));
		const runId = digest(['f41-run', project.id, workflow.id, executionId]),
			operationId = digest(['f01-f41-register-v1', project.id, workflow.id, executionId, revision]),
			request = { executionId, revision, planDigest, operationId, runId };
		const checkpoints = frames.map((f) => ({
			stepIndex: f.stepIndex,
			nodeId: f.nodeId,
			inputDigest: digest(f.request),
			outputDigest: digest(f.response),
		}));
		let tamper: 'none' | 'journal-key' | 'trace-key' | 'content' | 'journal-order' | 'expired' =
			'none';
		const calls = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const uri = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url),
				isJournal = uri.hostname === 'f41.example.test';
			expect(init?.redirect).toBe('error');
			if (typeof init?.body !== 'string') throw Error('Missing signed trace request.');
			const req = JSON.parse(init.body) as {
				principal: unknown;
				workflowId: string;
				request: unknown;
			};
			expect(req.principal).toEqual(principal);
			expect(req.workflowId).toBe(workflow.id);
			expect(uri.pathname).toBe(isJournal ? '/bridge/replay/journal' : '/bridge/replay/trace');
			expect(new Headers(init.headers).get('Authorization')).toBe(
				'Bearer ' +
					(isJournal ? process.env.F42_TEST_JOURNAL_TOKEN : process.env.F42_TEST_TRACE_TOKEN),
			);
			expect(req.request).toEqual(isJournal ? request : { ...request, journalDigest });
			const result = isJournal
				? {
						runId,
						planDigest,
						revision,
						sequence: 101,
						tailHash: journalDigest,
						status: 'completed',
						completedStepIds: frames.map((f) => f.nodeId),
						checkpoints: tamper === 'journal-order' ? [...checkpoints].reverse() : checkpoints,
					}
				: {
						tenantId: project.id,
						executionId,
						workflowRevision: revision,
						journalDigest,
						frames:
							tamper === 'content'
								? [...frames.slice(0, 49), { ...frames[49], response: { answer: 'not recorded' } }]
								: frames,
					};
			const body = {
				principal,
				workflowId: workflow.id,
				purpose: isJournal ? 'replay/journal' : 'replay/trace',
				requestDigest: digest(req.request),
				keyId: (isJournal ? journalRecord : traceRecord).keyId,
				expiresAtMs: tamper === 'expired' ? Date.now() - 1000 : Date.now() + 60000,
				result,
			};
			const signer = isJournal
				? tamper === 'journal-key'
					? traceSigner
					: journal
				: tamper === 'trace-key'
					? journal
					: traceSigner;
			return await Promise.resolve(
				new Response(
					JSON.stringify({
						body,
						signature: sign(
							null,
							Buffer.from(
								canonicalNrj8nJson([
									isJournal ? 'nrj8n-f41-journal-v1' : 'nrj8n-r38-replay-trace-v1',
									body,
								]),
							),
							signer.privateKey,
						).toString('hex'),
					}),
				),
			);
		});
		const reported = vi.spyOn(Container.get(ErrorReporter), 'error'),
			diagnostics = (body: unknown) =>
				JSON.stringify({
					body,
					errors: reported.mock.calls.map(([e]) => (e instanceof Error ? e.stack : String(e))),
				});
		const capture = async (key: string) =>
			await agent.post(root).set('Idempotency-Key', key).send({});
		expect((await agent.post(root).set('Idempotency-Key', 'spoof').send({ frames })).status).toBe(
			400,
		);
		expect(
			(
				await server
					.authAgentFor(stranger, { noRest: true })
					.post(root)
					.set('Idempotency-Key', 'foreign')
					.send({})
			).status,
		).toBe(403);
		expect(
			(
				await agent
					.post(root.replace(workflow.id, otherWorkflow.id))
					.set('Idempotency-Key', 'wrong-workflow')
					.send({})
			).status,
		).toBe(403);
		for (const [mode, status] of [
			['journal-key', 403],
			['trace-key', 403],
			['content', 409],
			['journal-order', 409],
			['expired', 403],
		] as const) {
			tamper = mode;
			const response = await capture(mode);
			expect(response.status, diagnostics(response.body)).toBe(status);
		}
		tamper = 'none';
		const made = await capture('capture');
		expect(made.status, diagnostics(made.body)).toBe(200);
		expect(made.body.data.result.frameCount).toBe(50);
		const id = made.body.data.result.id as string,
			previous = calls.mock.calls.length;
		const timeline = await agent.get(root + '/' + id);
		expect(timeline.status, diagnostics(timeline.body)).toBe(200);
		expect(timeline.body.data).toMatchObject({
			id,
			version: 1,
			executionId,
			journalDigest,
			patched: false,
			fromStep: 0,
		});
		expect(timeline.body.data.frames).toEqual(
			frames.map(({ stepIndex, nodeId, kind, providerId }) => ({
				stepIndex,
				nodeId,
				kind,
				providerId,
			})),
		);
		expect(JSON.stringify(timeline.body)).not.toContain(privateText);
		const replay = await agent.post(root + '/' + id + '/verify').send({ version: 1 });
		expect(replay.status, diagnostics(replay.body)).toBe(200);
		expect(replay.body.data).toMatchObject({
			id,
			version: 1,
			complete: true,
			cachedReads: 50,
			rejectedInvocations: 0,
			liveCalls: 0,
		});
		expect(replay.body.data.replayMs).toBeLessThan(200);
		const fork = await agent
			.post(root + '/' + id + '/forks')
			.set('Idempotency-Key', 'fork')
			.send({ version: 1, replayFromStep: 20, patchedNodeState: { secret: privateText } });
		expect(fork.status, diagnostics(fork.body)).toBe(200);
		expect((await agent.post(root + '/' + id + '/verify').send({ version: 2 })).status).toBe(409);
		const patched = await agent.get(root + '/' + id + '?version=2');
		expect(patched.status, diagnostics(patched.body)).toBe(200);
		expect(patched.body.data).toMatchObject({ fromStep: 20, patched: true, version: 2 });
		expect(JSON.stringify(patched.body)).not.toContain(privateText);
		const original = await agent.get(root + '/' + id + '?version=1');
		expect(original.body.data).toMatchObject({ fromStep: 0, patched: false, version: 1 });
		expect(calls.mock.calls.length).toBe(previous);
	}, 90000);
});
