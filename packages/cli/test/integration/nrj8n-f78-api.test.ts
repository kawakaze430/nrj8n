import { createTeamProject, createWorkflow, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { topologyDigest, type TopologyScope } from 'n8n-core';
import { generateKeyPairSync, sign } from 'node:crypto';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const names = ['NRJ8N_TOPOLOGY_AUTHORITY', 'NRJ8N_F78_TEST_TOKEN'] as const,
	original = new Map(names.map((k) => [k, process.env[k]]));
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
beforeEach(async () => {
	for (const key of names) delete process.env[key];
	await testDb.truncate(['WorkflowEntity', 'User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	for (const key of names) {
		const value = original.get(key);
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
});
describe('F78 native authenticated topology endpoints', () => {
	test('uses native project and workflow scope and only queues a verified profile, never accepts caller savings or merge status', async () => {
		await createOwner();
		const [member, stranger] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, member),
			other = await createTeamProject(undefined, stranger),
			workflow = await createWorkflow({}, project),
			otherWorkflow = await createWorkflow({}, other),
			root = '/api/v2/nrj8n/topology-advisor/',
			path = root + project.id + '/' + workflow.id,
			agent = server.authAgentFor(member, { noRest: true }),
			input = { workspaceId: project.id, workflowId: workflow.id, profileRef: 'profile' },
			body = { idempotencyKey: 'proposal', input };
		expect((await server.restlessAgent.post(path).send(body)).status).toBe(401);
		expect(
			(await server.authAgentFor(stranger, { noRest: true }).post(path).send(body)).status,
		).toBe(403);
		expect((await agent.post(path).set('x-actor-id', 'spoof').send(body)).status).toBe(403);
		expect(
			(
				await agent
					.post(root + project.id + '/' + otherWorkflow.id)
					.send({ ...body, input: { ...input, workflowId: otherWorkflow.id } })
			).status,
		).toBe(403);
		expect(
			(
				await agent.post(path).send({
					...body,
					input: { ...input, shadowReplayVerified: true, baselineMonthlyCostCents: 1000000 },
				})
			).status,
		).toBe(400);
		expect((await agent.post(path).send(body)).status).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const services = ['native', 'r07', 'r38', 'f46', 'f53'] as const,
			keys = new Map(services.map((n) => [n, generateKeyPairSync('ed25519')])),
			caseKey = generateKeyPairSync('ed25519');
		const keyRecord = (key: typeof caseKey.publicKey, id: string) => ({
			keyId: id,
			pem: key.export({ format: 'pem', type: 'spki' }).toString(),
			expiresAtMs: Date.now() + 3600000,
		});
		const profile = {
			profileRef: 'profile',
			allowedKinds: ['parallelize_branches'],
			gitProfileRef: 'git',
			gitRepository: 'test/workflows',
			optimizerModelRef: 'r38',
		};
		process.env.NRJ8N_F78_TEST_TOKEN = 'test-native-token';
		const workerActors: string[] = [];
		const config = () =>
			JSON.stringify({
				...Object.fromEntries(
					services.map((n) => [
						n,
						{
							base: 'https://' + n + '.example.test',
							tokenEnv: 'NRJ8N_F78_TEST_TOKEN',
							keys: [keyRecord(keys.get(n)!.publicKey, n)],
						},
					]),
				),
				f46CaseKeys: [keyRecord(caseKey.publicKey, 'case')],
				bindings: [
					{
						tenantId: project.id,
						workspaceId: project.id,
						workflowId: workflow.id,
						profile,
						configureActors: [member.id],
						readActors: [member.id],
						workerActors,
						f46CaseKeyIds: ['case'],
					},
				],
			});
		process.env.NRJ8N_TOPOLOGY_AUTHORITY = config();
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
			const url = new URL(String(input));
			expect([
				'https://native.example.test/authorize',
				'https://r07.example.test/telemetry/recent',
			]).toContain(url.href);
			expect(init?.redirect).toBe('error');
			const req = JSON.parse(String(init?.body)) as { scope: TopologyScope; request: unknown };
			const isTelemetry = url.hostname === 'r07.example.test';
			const baseline = topologyDigest('baseline'),
				metric = {
					latencyMs: 100,
					costMicros: 10000,
					tokens: 100,
					jsonValid: true,
					qualityBps: 10000,
				};
			const now = Date.now(),
				result = isTelemetry
					? {
							telemetryRef: 'telemetry-fixture',
							scope: req.scope,
							activeRevisionDigest: baseline,
							windowStartMs: now - 30 * 86400000,
							windowEndMs: now,
							observedExecutions: 10000,
							traceDigest: topologyDigest('traces'),
							graph: {
								revisionDigest: baseline,
								nodes: [
									{
										id: 'a',
										nodeType: 'native.read',
										effect: 'read',
										credentialScopeDigest: topologyDigest('credential'),
										configDigest: topologyDigest('config'),
										modelRef: null,
										batchSize: 1,
										cacheTtlSeconds: 0,
										cacheScope: 'none',
									},
								],
								edges: [],
							},
							cases: Array.from({ length: 1000 }, (_, i) => ({
								eventId: 'event-' + i,
								captureDigest: topologyDigest(['capture', i]),
								outputDigest: topologyDigest(['output', i]),
								status: 'success',
								metrics: metric,
							})),
							hotspots: [
								{
									nodeId: 'a',
									traceSpanCount: 1000,
									p95Ms: 100,
									failures: 0,
									costMicros: '10000000',
								},
							],
						}
					: { allowed: true };
			const signed = {
				service: isTelemetry ? 'r07' : 'native',
				scope: req.scope,
				purpose: isTelemetry ? 'telemetry/recent' : 'authorize',
				requestDigest: topologyDigest(req.request),
				keyId: isTelemetry ? 'r07' : 'native',
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const signature = sign(
				null,
				Buffer.from(canonical(['nrj8n-f78-provider-v1', signed])),
				keys.get(isTelemetry ? 'r07' : 'native')!.privateKey,
			).toString('hex');
			return await Promise.resolve(new Response(JSON.stringify({ body: signed, signature })));
		});
		const made = await agent.post(path).send(body);
		expect(made.status).toBe(200);
		const id = made.body.data.result.id as string;
		expect((await agent.get(path + '/' + id)).body.data).toMatchObject({
			id,
			status: 'queued',
			summary: null,
			preview: null,
		});
		expect((await agent.get(path)).body.data).toEqual([
			expect.objectContaining({ id, status: 'queued' }),
		]);
		expect(
			(
				await agent
					.post(path + '/' + id)
					.send({ idempotencyKey: 'merge', input: { version: 1, proposalStatus: 'merged' } })
			).status,
		).toBe(400);
		const scheduled = await agent
			.post(path + '/schedules')
			.send({ idempotencyKey: 'schedule', input: { ...input, cadenceMinutes: 60 } });
		expect(scheduled.status).toBe(200);
		expect((await agent.get(path + '/schedules')).body.data).toMatchObject([
			{ enabled: true, cadenceMinutes: 60 },
		]);
		const workerPath = root + 'workers/' + project.id + '/dispatch';
		expect((await agent.post(workerPath + '/advance').send({})).status).toBe(403);
		workerActors.push(member.id);
		process.env.NRJ8N_TOPOLOGY_AUTHORITY = config();
		const due = await agent.post(workerPath + '/due').send({});
		expect(due.status).toBe(200);
		expect(due.body.data).toBeNull();
		const advanced = await agent.post(workerPath + '/advance').send({});
		expect(advanced.status, JSON.stringify(advanced.body)).toBe(200);
		expect(advanced.body.data).toMatchObject({ id, status: 'telemetry_verified', version: 2 });
		expect(
			(
				await agent
					.post(path + '/' + id)
					.send({ idempotencyKey: 'reject', input: { version: 2, action: 'reject' } })
			).body.data.result.status,
		).toBe('rejected');
	}, 60000);
});
