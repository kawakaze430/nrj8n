import { createTeamProject, createWorkflow, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { ErrorReporter, publicKeyId, GITOPS_GENESIS, InstanceSettings } from 'n8n-core';
import { generateKeyPairSync, createHash, sign, verify } from 'node:crypto';
import { vi } from 'vitest';
import { Nrj8nGitOpsVersioningController } from '@/controllers/nrj8n-gitops-versioning.controller';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = [
		'NRJ8N_F05_AUTHORITY',
		'NRJ8N_F05_AUTO_DISPATCH',
		'F05_TEST_REVISION_KEY',
		'F05_TEST_BRIDGE_KEY',
		'F05_TEST_ENCRYPTION_KEY',
		'F05_TEST_BRIDGE_TOKEN',
		'F05_TEST_POLICY_TOKEN',
	] as const,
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
const digest = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');
beforeEach(async () => {
	for (const k of envs) delete process.env[k];
	await testDb.truncate(['WorkflowEntity', 'User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	for (const key of envs) {
		const value = original.get(key);
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
});
describe('F05 actual authenticated host API and raw F53 canonical bridge wire', () => {
	test('rejects unrelated workflows and forged bridge token, creates signed local revision, streams staging intent without direct production activation', async () => {
		await createOwner();
		const [member, stranger] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, member),
			other = await createTeamProject(undefined, stranger),
			workflow = await createWorkflow({}, project),
			otherWorkflow = await createWorkflow({}, other),
			root = '/api/v2/nrj8n/gitops-workflow-versioning/',
			path = root + project.id + '/' + workflow.id,
			agent = server.authAgentFor(member, { noRest: true }),
			definition = {
				id: workflow.id,
				name: 'private definition',
				nodes: [{ id: 'a', name: 'Start', type: 'n8n-nodes-base.manualTrigger', parameters: {} }],
				connections: {},
			},
			input = {
				workflowId: workflow.id,
				branch: 'main',
				semver: '1.0.0',
				parentDigest: GITOPS_GENESIS,
				workflowDefinition: definition,
			};
		expect(
			(
				await server.restlessAgent
					.post(path + '/revisions')
					.set('Idempotency-Key', 'one')
					.send(input)
			).status,
		).toBe(401);
		expect((await server.authAgentFor(stranger, { noRest: true }).get(path)).status).toBe(403);
		expect((await agent.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		expect((await agent.get(root + project.id + '/' + otherWorkflow.id)).status).toBe(403);
		expect((await agent.post(path + '/revisions').send(input)).status).toBe(400);
		expect(
			(
				await agent
					.post(path + '/revisions')
					.set('Idempotency-Key', 'one')
					.send(input)
			).status,
		).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const revision = generateKeyPairSync('ed25519'),
			bridge = generateKeyPairSync('ed25519'),
			policy = generateKeyPairSync('ed25519'),
			deploy = generateKeyPairSync('ed25519');
		const publicRecord = (k: typeof revision.publicKey) => ({
			keyId: publicKeyId(k),
			pem: k.export({ format: 'pem', type: 'spki' }).toString(),
			expiresAtMs: Date.now() + 3600000,
		});
		const profile = {
			repository: 'team/workflows',
			artifactPath: 'workflows/flow.yaml',
			requesterProviderId: 1,
			allowedReviewerIds: [2, 3],
			minimumApprovals: 2,
			requiredChecks: [{ name: 'NRJ8N Ephemeral Workflow Preview', appId: 10 }],
		};
		process.env.F05_TEST_REVISION_KEY = revision.privateKey
			.export({ format: 'pem', type: 'pkcs8' })
			.toString();
		process.env.F05_TEST_BRIDGE_KEY = bridge.privateKey
			.export({ format: 'pem', type: 'pkcs8' })
			.toString();
		process.env.F05_TEST_ENCRYPTION_KEY = 'ab'.repeat(32);
		process.env.F05_TEST_BRIDGE_TOKEN = 'bridge-test-token-'.repeat(3);
		process.env.F05_TEST_POLICY_TOKEN = 'policy-fixture-token';
		const actions = ['create', 'read', 'export', 'import', 'promote', 'rollback', 'review'];
		let automatedWorkers: Array<{ tenantId: string; actorId: string }> = [];
		const config = () =>
			JSON.stringify({
				revisionPrivateKeyEnv: 'F05_TEST_REVISION_KEY',
				bridgePrivateKeyEnv: 'F05_TEST_BRIDGE_KEY',
				encryptionKeyEnv: 'F05_TEST_ENCRYPTION_KEY',
				revisionKeys: [publicRecord(revision.publicKey)],
				policy: {
					base: 'https://policy.example.test',
					tokenEnv: 'F05_TEST_POLICY_TOKEN',
					keys: [publicRecord(policy.publicKey)],
				},
				deploy: {
					base: 'https://deploy.example.test',
					tokenEnv: 'F05_TEST_POLICY_TOKEN',
					keys: [publicRecord(deploy.publicKey)],
				},
				automatedWorkers,
				bindings: [
					{
						tenantId: project.id,
						workspaceId: project.id,
						workflowId: workflow.id,
						bridgeTokenEnv: 'F05_TEST_BRIDGE_TOKEN',
						profile,
						grants: [{ actorId: member.id, actions, environments: ['staging', 'production'] }],
					},
				],
			});
		process.env.NRJ8N_F05_AUTHORITY = config();
		let deployments = 0;
		let expectedActiveDigest: string | null = null;
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const u = new URL(typeof url === 'string' ? url : url instanceof URL ? url.href : url.url);
			expect(['https://policy.example.test', 'https://deploy.example.test']).toContain(u.origin);
			expect(init?.redirect).toBe('error');
			if (typeof init?.body !== 'string') throw Error('Expected policy JSON request.');
			const req = JSON.parse(init.body) as {
					principal: unknown;
					scope: unknown;
					request: {
						contentDigest: string;
						operationId: string;
						promotionId: string;
						revisionDigest: string;
						environment: string;
						action: string;
						expectedActiveDigest: string | null;
					};
				},
				purpose = u.pathname.slice(1);
			let result: unknown;
			if (purpose === 'workflow/verify')
				result = {
					contentDigest: req.request.contentDigest,
					checks: [
						{ name: 'schema', passed: true, artifactDigest: 'a'.repeat(64) },
						{ name: 'lint', passed: true, artifactDigest: 'b'.repeat(64) },
						{ name: 'security', passed: true, artifactDigest: 'c'.repeat(64) },
					],
				};
			else if (purpose === 'workflow/export-authorize') result = { allowed: true };
			else if (purpose === 'workflow/apply-cas') {
				expect(u.origin).toBe('https://deploy.example.test');
				expect(req.request.environment).toBe('staging');
				expect(req.request.action).toBe('promote');
				expect(req.request.expectedActiveDigest).toBe(expectedActiveDigest);
				deployments++;
				result = {
					operationId: req.request.operationId,
					promotionId: req.request.promotionId,
					revisionDigest: req.request.revisionDigest,
					environment: req.request.environment,
					applied: true,
					receiptId: 'native-deployment-fixture',
				};
			} else throw Error('Unexpected native policy request ' + purpose);
			const service = u.origin === 'https://deploy.example.test' ? 'deploy' : 'policy',
				signer = service === 'deploy' ? deploy : policy;
			const body = {
				service,
				principal: req.principal,
				scope: req.scope,
				purpose,
				requestDigest: digest(req.request),
				keyId: publicKeyId(signer.publicKey),
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const signature = sign(
				null,
				Buffer.from(canonical(['nrj8n-f05-native-v1', body])),
				signer.privateKey,
			).toString('hex');
			return await Promise.resolve(new Response(JSON.stringify({ body, signature })));
		});
		const reported = vi.spyOn(Container.get(ErrorReporter), 'error');
		const diagnostic = (body: unknown) =>
			JSON.stringify({
				body,
				errors: reported.mock.calls.map(([error]) =>
					error instanceof Error ? error.stack : String(error),
				),
			});
		const made = await agent
			.post(path + '/revisions')
			.set('Idempotency-Key', 'one')
			.send(input);
		expect(made.status, diagnostic(made.body)).toBe(200);
		const v = made.body.data.result as { revisionId: string; revisionDigest: string };
		const meta = await agent.get(path + '/revisions/' + v.revisionDigest);
		expect(meta.status).toBe(200);
		expect(meta.body.data.revisionDigest).toBe(v.revisionDigest);
		expect(meta.body.data).not.toHaveProperty('definition');
		const request = {
				principal: { tenantId: project.id, actorId: member.id },
				scope: { workspaceId: project.id, workflowId: workflow.id },
				revisionDigest: v.revisionDigest,
			},
			bridgePath = root + 'bridge/revision/read';
		expect((await server.restlessAgent.post(bridgePath).send(request)).status).toBe(403);
		expect(
			(
				await server.restlessAgent
					.post(bridgePath)
					.set('Authorization', 'Bearer ' + 'wrong'.repeat(10))
					.send(request)
			).status,
		).toBe(403);
		const response = await server.restlessAgent
			.post(bridgePath)
			.set('Authorization', 'Bearer ' + process.env.F05_TEST_BRIDGE_TOKEN)
			.send(request);
		expect(response.status, diagnostic(response.body)).toBe(200);
		expect(response.body.definition).toEqual(definition);
		expect(response.body).not.toHaveProperty('data');
		const metadataBridge = await server.restlessAgent
			.post(root + 'bridge/revision/metadata')
			.set('Authorization', 'Bearer ' + process.env.F05_TEST_BRIDGE_TOKEN)
			.send(request);
		expect(metadataBridge.status).toBe(200);
		expect(metadataBridge.body.body).toMatchObject({
			revisionId: v.revisionId,
			revisionDigest: v.revisionDigest,
			contentDigest: response.body.manifest.contentDigest,
		});
		expect(metadataBridge.body.body).not.toHaveProperty('definition');
		expect(
			verify(
				null,
				Buffer.from(canonical(['f05-canonical-revision-metadata-v1', metadataBridge.body.body])),
				bridge.publicKey,
				Buffer.from(metadataBridge.body.signature, 'hex'),
			),
		).toBe(true);
		const exportResponse = await server.restlessAgent
			.post(root + 'bridge/export/authorize')
			.set('Authorization', 'Bearer ' + process.env.F05_TEST_BRIDGE_TOKEN)
			.send({
				...request,
				repository: profile.repository,
				artifactPath: profile.artifactPath,
				contentDigest: response.body.manifest.contentDigest,
			});
		expect(exportResponse.status).toBe(200);
		expect(exportResponse.body.body.allowed).toBe(true);
		expect(
			(
				await agent
					.post(path + '/revisions/' + v.revisionId + '/promotions')
					.set('Idempotency-Key', 'bypass')
					.send({ action: 'promote', targetEnvironment: 'production', expectedActiveDigest: null })
			).status,
		).toBe(400);
		const staged = await agent
			.post(path + '/revisions/' + v.revisionId + '/promotions')
			.set('Idempotency-Key', 'stage')
			.send({ action: 'promote', targetEnvironment: 'staging', expectedActiveDigest: null });
		expect(staged.status).toBe(200);
		const promotionId = staged.body.data.result.promotionId as string,
			progress = await agent.get(path + '/promotions/' + promotionId);
		expect(progress.body.data.status).toBe('queued');
		const stream = await agent
			.get(path + '/promotions/' + promotionId + '/events')
			.set('Accept', 'text/event-stream');
		expect(stream.status).toBe(200);
		expect(stream.text).toContain('event: gitops-promotion');
		const workerPath = root + 'workers/' + project.id + '/dispatch';
		expect((await agent.post(workerPath).send({})).status).toBe(403);
		actions.push('deploy');
		process.env.NRJ8N_F05_AUTHORITY = config();
		const dispatch = await agent.post(workerPath).send({});
		expect(dispatch.status, diagnostic(dispatch.body)).toBe(200);
		expect(dispatch.body.data.result).toMatchObject({
			status: 'applied',
			activeDigest: v.revisionDigest,
		});
		expect(deployments).toBe(1);
		expect((await agent.get(path + '/promotions/' + promotionId)).body.data.status).toBe('applied');
		expect(
			(
				await agent
					.post(path + '/revisions/' + v.revisionId + '/rollback')
					.set('Idempotency-Key', 'unsafe')
					.send({ revisionDigest: v.revisionDigest, expectedActiveDigest: null })
			).status,
		).toBe(400);
		// Opt-in leader scheduling uses the same signed native provider flow.
		const next = await agent
			.post(path + '/revisions')
			.set('Idempotency-Key', 'next-version')
			.send({
				...input,
				parentDigest: v.revisionDigest,
				semver: '1.0.1',
				workflowDefinition: { ...definition, name: 'next private definition' },
			});
		expect(next.status, diagnostic(next.body)).toBe(200);
		const second = next.body.data.result as { revisionId: string; revisionDigest: string };
		expectedActiveDigest = v.revisionDigest;
		const nextStage = await agent
			.post(path + '/revisions/' + second.revisionId + '/promotions')
			.set('Idempotency-Key', 'next-stage')
			.send({ action: 'promote', targetEnvironment: 'staging', expectedActiveDigest });
		expect(nextStage.status, diagnostic(nextStage.body)).toBe(200);
		const secondPromotion = String(nextStage.body.data.result.promotionId);
		const scheduler = Container.get(Nrj8nGitOpsVersioningController);
		expect(await scheduler.runConfiguredWorkers()).toBe(0);
		expect(deployments).toBe(1);
		process.env.NRJ8N_F05_AUTO_DISPATCH = 'true';
		automatedWorkers = [{ tenantId: project.id, actorId: stranger.id }];
		process.env.NRJ8N_F05_AUTHORITY = config();
		const leader = vi
			.spyOn(Container.get(InstanceSettings), 'isLeader', 'get')
			.mockReturnValue(true);
		await expect(scheduler.runConfiguredWorkers()).rejects.toThrow('authority is not configured');
		expect(deployments).toBe(1);
		automatedWorkers = [{ tenantId: project.id, actorId: member.id }];
		process.env.NRJ8N_F05_AUTHORITY = config();
		leader.mockReturnValue(false);
		expect(await scheduler.runConfiguredWorkers()).toBe(0);
		expect(deployments).toBe(1);
		leader.mockReturnValue(true);
		expect(await scheduler.runConfiguredWorkers()).toBe(1);
		expect(deployments).toBe(2);
		expect((await agent.get(path + '/promotions/' + secondPromotion)).body.data.status).toBe(
			'applied',
		);
		await scheduler.runConfiguredWorkers();
		expect(deployments).toBe(2);
	}, 60000);
});
