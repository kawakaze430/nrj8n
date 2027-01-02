import { createTeamProject, createWorkflow, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	canonicalDagDefinitionDigest,
	canonicalDagDigest,
	canonicalDagRunId,
	canonicalDagRegistration,
	ErrorReporter,
	type CanonicalDagPlan,
} from 'n8n-core';
import { createHash, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const server = setupTestServer({
	endpointGroups: ['nrj8n-durable-dag'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = [
		'NRJ8N_F01_AUTHORITY',
		'F01_TEST_SOURCE_KEY',
		'F01_TEST_BRIDGE_TOKEN',
		'F01_TEST_JOURNAL_TOKEN',
	] as const,
	original = new Map(envs.map((n) => [n, process.env[n]]));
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
const publicId = (k: KeyObject) =>
	createHash('sha256')
		.update(k.export({ format: 'der', type: 'spki' }))
		.digest('hex');
beforeEach(async () => {
	for (const n of envs) delete process.env[n];
	await testDb.truncate(['WorkflowEntity', 'User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	for (const n of envs) {
		const v = original.get(n);
		if (v === undefined) delete process.env[n];
		else process.env[n] = v;
	}
});
describe('F01 actual native canonical compiler and F41 signed journal handoff', () => {
	test('pins scoped source, rejects forged receipts, retries stable registration and projects only canonical progress', async () => {
		await createOwner();
		const [member, other] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, member),
			outsiderProject = await createTeamProject(undefined, other),
			workflow = await createWorkflow({}, project),
			outsiderWorkflow = await createWorkflow({}, outsiderProject);
		const root = '/api/v2/nrj8n/durable-dag-workflow-runtime',
			path = root + '/' + project.id,
			agent = server.authAgentFor(member, { noRest: true }),
			nodes = [
				{ id: 'b', type: 'test-pure', dependsOn: ['a'], config: { value: 2 } },
				{ id: 'a', type: 'test-pure', dependsOn: [], config: { private: 'not-in-bridge-plan' } },
			],
			initialContext = { input: 'protected-initial-input' },
			revision = 'a'.repeat(64),
			input = {
				workflowName: 'Canonical example',
				nodes,
				initialContext,
				executionTarget: { workflowId: workflow.id, revisionDigest: revision },
			};
		expect((await agent.post(path).set('Idempotency-Key', 'canonical').send(input)).status).toBe(
			503,
		);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const source = generateKeyPairSync('ed25519'),
			journal = generateKeyPairSync('ed25519'),
			key = {
				keyId: publicId(journal.publicKey),
				pem: journal.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
				expiresAtMs: Date.now() + 3600000,
			};
		process.env.F01_TEST_SOURCE_KEY = source.privateKey
			.export({ format: 'pem', type: 'pkcs8' })
			.toString();
		process.env.F01_TEST_BRIDGE_TOKEN = 'f01-source-fixture-token-'.repeat(3);
		process.env.F01_TEST_JOURNAL_TOKEN = 'f41-journal-fixture-token-'.repeat(3);
		process.env.NRJ8N_F01_AUTHORITY = JSON.stringify({
			sourcePrivateKeyEnv: 'F01_TEST_SOURCE_KEY',
			journal: {
				base: 'https://journal.example.test/bridge',
				tokenEnv: 'F01_TEST_JOURNAL_TOKEN',
				keys: [key],
			},
			bindings: [
				{
					tenantId: project.id,
					bridgeTokenEnv: 'F01_TEST_BRIDGE_TOKEN',
					manifest: {
						workflowId: workflow.id,
						revisionDigest: revision,
						definitionDigest: canonicalDagDefinitionDigest(nodes),
						steps: [
							{ stepId: 'a', kind: 'pure', adapterRef: 'fixture/a' },
							{ stepId: 'b', kind: 'pure', adapterRef: 'fixture/b' },
						],
					},
					grants: [
						{
							actorId: member.id,
							actions: ['create', 'read-source', 'read-input', 'dispatch', 'refresh'],
						},
					],
				},
			],
		});
		expect(
			(
				await agent
					.post(path)
					.set('Idempotency-Key', 'bad-revision')
					.send({
						...input,
						executionTarget: { ...input.executionTarget, revisionDigest: 'b'.repeat(64) },
					})
			).status,
		).toBe(403);
		expect(
			(
				await agent
					.post(path)
					.set('Idempotency-Key', 'bad-workflow')
					.send({
						...input,
						executionTarget: { ...input.executionTarget, workflowId: outsiderWorkflow.id },
					})
			).status,
		).toBe(403);
		expect(
			(
				await agent
					.post(path)
					.set('Idempotency-Key', 'bad-definition')
					.send({ ...input, nodes: [{ ...nodes[0], config: { changed: true } }, nodes[1]] })
			).status,
		).toBe(403);
		const reported = vi.spyOn(Container.get(ErrorReporter), 'error'),
			diagnostic = (body: unknown) =>
				JSON.stringify({
					body,
					errors: reported.mock.calls.map(([e]) => (e instanceof Error ? e.stack : String(e))),
				});
		const created = await agent.post(path).set('Idempotency-Key', 'canonical').send(input);
		expect(created.status, diagnostic(created.body)).toBe(201);
		const id = created.body.data.executionId as string,
			runPath = path + '/' + id,
			p = { tenantId: project.id, actorId: member.id };
		const planRequest = {
			principal: p,
			workflowId: workflow.id,
			request: { executionId: id, revision },
		};
		expect(
			(
				await server.restlessAgent
					.post(root + '/bridge/plan/read')
					.set('Authorization', 'Bearer ' + 'wrong'.repeat(10))
					.send(planRequest)
			).status,
		).toBe(403);
		const bridgeToken = 'Bearer ' + process.env.F01_TEST_BRIDGE_TOKEN;
		const planResponse = await server.restlessAgent
			.post(root + '/bridge/plan/read')
			.set('Authorization', bridgeToken)
			.send(planRequest);
		expect(planResponse.status, diagnostic(planResponse.body)).toBe(200);
		const { body, signature } = planResponse.body as {
				body: { principal: unknown; requestDigest: string; result: CanonicalDagPlan };
				signature: string;
			},
			plan = body.result;
		expect(body.principal).toEqual(p);
		expect(body.requestDigest).toBe(canonicalDagDigest(planRequest.request));
		expect(
			verify(
				null,
				Buffer.from(canonical(['nrj8n-f01-source-v1', body])),
				source.publicKey,
				Buffer.from(signature, 'hex'),
			),
		).toBe(true);
		expect(plan).toMatchObject({
			tenantId: project.id,
			workflowId: workflow.id,
			executionId: id,
			revision,
			steps: [
				{ stepId: 'a', dependsOn: [], adapterRef: 'fixture/a', kind: 'pure' },
				{ stepId: 'b', dependsOn: ['a'], adapterRef: 'fixture/b', kind: 'pure' },
			],
		});
		expect(JSON.stringify(plan)).not.toContain('not-in-bridge-plan');
		expect(JSON.stringify(plan)).not.toContain('protected-initial-input');
		const readInput = {
			...planRequest,
			request: {
				...planRequest.request,
				inputRef: plan.initialInputRef,
				inputDigest: plan.initialInputDigest,
			},
		};
		expect(
			(
				await server.restlessAgent
					.post(root + '/bridge/input/read')
					.set('Authorization', bridgeToken)
					.send({ ...readInput, request: { ...readInput.request, inputDigest: '0'.repeat(64) } })
			).status,
		).toBe(403);
		const checkpoint = await server.restlessAgent
			.post(root + '/bridge/input/read')
			.set('Authorization', bridgeToken)
			.send(readInput);
		expect(checkpoint.status).toBe(200);
		expect(checkpoint.body.body.result.input).toEqual(initialContext);
		const publicRead = await agent.get(runPath);
		expect(publicRead.body.data.status).toBe('checkpointed');
		expect(JSON.stringify(publicRead.body.data)).not.toContain('protected-initial-input');
		let forged = true,
			registrations = 0;
		const operationIds: string[] = [];
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const u = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url);
			expect(u.origin).toBe('https://journal.example.test');
			expect(init?.redirect).toBe('error');
			if (typeof init?.body !== 'string') throw Error('Expected canonical JSON.');
			const request = JSON.parse(init.body) as {
					principal: unknown;
					workflowId: string;
					request: { operationId: string; runId?: string };
				},
				purpose = u.pathname.endsWith('/plan/register') ? 'plan/register' : 'run/status';
			expect(request.principal).toEqual(p);
			expect(request.workflowId).toBe(workflow.id);
			const expected = canonicalDagRegistration(plan);
			expect(request.request).toEqual(
				purpose === 'plan/register' ? expected : { ...expected, runId: canonicalDagRunId(plan) },
			);
			if (purpose === 'plan/register') {
				registrations++;
				operationIds.push(request.request.operationId);
			}
			const result = {
				runId: canonicalDagRunId(plan),
				planDigest: canonicalDagDigest(plan),
				revision,
				sequence: purpose === 'plan/register' ? 1 : 6,
				tailHash: (purpose === 'plan/register' ? '1' : '6').repeat(64),
				status: purpose === 'plan/register' ? 'running' : 'completed',
				completedStepIds: purpose === 'plan/register' ? [] : ['a', 'b'],
			};
			const value = {
				principal: p,
				workflowId: workflow.id,
				purpose,
				requestDigest: canonicalDagDigest(request.request),
				keyId: publicId(journal.publicKey),
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const sig = sign(
				null,
				Buffer.from(canonical(['nrj8n-f41-journal-v1', value])),
				forged ? source.privateKey : journal.privateKey,
			).toString('hex');
			return await Promise.resolve(new Response(JSON.stringify({ body: value, signature: sig })));
		});
		const blocked = await agent.post(path + '/canonical/dispatch').send({});
		expect(blocked.status, diagnostic(blocked.body)).toBe(200);
		expect(blocked.body.data.state).toBe('retrying');
		expect((await agent.get(runPath)).body.data.status).toBe('checkpointed');
		await sleep(5200);
		forged = false;
		const handed = await agent.post(path + '/canonical/dispatch').send({});
		expect(handed.status, diagnostic(handed.body)).toBe(200);
		expect(handed.body.data.result).toMatchObject({
			state: 'handed-off',
			status: 'running',
			completedNodes: [],
		});
		expect(registrations).toBe(2);
		expect(new Set(operationIds).size).toBe(1);
		const refreshed = await agent.post(runPath + '/refresh').send({});
		expect(refreshed.status, diagnostic(refreshed.body)).toBe(200);
		expect(refreshed.body.data).toMatchObject({
			status: 'completed',
			completedNodes: ['a', 'b'],
			canonicalRun: { runId: canonicalDagRunId(plan), sequence: 6, status: 'completed' },
		});
		const terminal = await agent.get(runPath);
		expect(terminal.body.data).toMatchObject({
			status: 'completed',
			degradedFallbackUsed: false,
			completedNodes: ['a', 'b'],
		});
		expect((await server.authAgentFor(other, { noRest: true }).get(runPath)).status).toBe(403);
	}, 60000);
});
