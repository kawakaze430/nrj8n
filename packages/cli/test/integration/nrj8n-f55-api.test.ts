import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { embedKeyId } from 'n8n-core';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envs = ['NRJ8N_EMBED_AUTHORITY', 'NRJ8N_TEST_EMBED_SIGNER', 'NRJ8N_TEST_EMBED_PKCE'] as const,
	original = new Map(envs.map((k) => [k, process.env[k]]));
beforeEach(async () => {
	for (const key of envs) delete process.env[key];
	await testDb.truncate(['User', 'Project']);
});
afterEach(() => {
	for (const key of envs) {
		const value = original.get(key);
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
});
describe('F55 native host administration and external customer CORS/bearer boundary', () => {
	test('rejects unauthenticated administrator, forged origin/header and cross-project scope before native OAuth', async () => {
		await createOwner();
		const [member, stranger] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, member),
			other = await createTeamProject(undefined, stranger),
			origin = 'https://embed.example.test';
		const root = '/api/v2/nrj8n/embedded-ipaas/',
			path = root + project.id + '/admin',
			agent = server.authAgentFor(member, { noRest: true }),
			register = {
				workspaceId: project.id,
				customerId: 'customer',
				hostApp: 'isv_custom',
				profileRef: 'profile',
			},
			body = { idempotencyKey: 'one', input: register };
		expect((await server.restlessAgent.post(path).send(body)).status).toBe(401);
		expect(
			(await server.authAgentFor(stranger, { noRest: true }).post(path).send(body)).status,
		).toBe(403);
		expect((await agent.post(path).set('x-actor-id', 'spoof').send(body)).status).toBe(403);
		expect(
			(await agent.post(path).send({ ...body, input: { ...register, workspaceId: other.id } }))
				.status,
		).toBe(400);
		expect((await agent.post(path).send(body)).status).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const keys = generateKeyPairSync('ed25519'),
			pem = keys.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
			trusted = { pem, keyId: embedKeyId(keys.publicKey), expiresAtMs: Date.now() + 3600000 };
		process.env.NRJ8N_TEST_EMBED_SIGNER = keys.privateKey
			.export({ format: 'pem', type: 'pkcs8' })
			.toString();
		process.env.NRJ8N_TEST_EMBED_PKCE = randomBytes(32).toString('hex');
		process.env.NRJ8N_EMBED_AUTHORITY = JSON.stringify({
			issuer: 'test-issuer',
			signKeyEnv: 'NRJ8N_TEST_EMBED_SIGNER',
			pkceEncryptionKeyEnv: 'NRJ8N_TEST_EMBED_PKCE',
			bridgeBase: 'https://bridge.example.test/native',
			bridgeSecretEnv: 'NRJ8N_TEST_EMBED_BRIDGE',
			bridgeKeys: [trusted],
			verifyKeys: [trusted],
			profiles: [
				{
					...register,
					tenantId: project.id,
					brandName: 'OEM',
					allowedOrigins: [origin],
					allowedScopes: ['connection:read'],
					monthlyQuota: 100,
					adminActorIds: [member.id],
					workerActorIds: [],
					actorGrants: [{ actorId: 'guest', origins: [origin], scopes: ['connection:read'] }],
					providers: [],
				},
			],
		});
		const made = await agent.post(path).send(body);
		expect(made.status).toBe(200);
		const id = made.body.data.result.id as string,
			client = root + project.id + '/client/' + id;
		expect((await agent.get(path + '/' + id)).body.data.customerId).toBe('customer');
		expect(
			(
				await agent
					.post(path)
					.send({ idempotencyKey: 'wrong', input: { ...register, monthlyQuota: 1000000 } })
			).status,
		).toBe(400);
		expect(
			(
				await server.restlessAgent
					.options(client)
					.set('Origin', origin)
					.set('Access-Control-Request-Method', 'POST')
					.set('Access-Control-Request-Headers', 'authorization,content-type')
			).status,
		).toBe(204);
		expect(
			(
				await server.restlessAgent
					.options(client)
					.set('Origin', 'https://wrong.example.test')
					.set('Access-Control-Request-Method', 'POST')
			).status,
		).toBe(403);
		expect(
			(
				await server.restlessAgent
					.post(client)
					.set('Origin', origin)
					.send({ action: 'connections' })
			).status,
		).toBe(403);
		expect(
			(
				await server.restlessAgent
					.post(client)
					.set('Origin', origin)
					.set('Authorization', 'Bearer a.b.c')
					.send({ action: 'connections' })
			).status,
		).toBe(403);
		expect(
			(
				await server.restlessAgent
					.post(root + other.id + '/client/' + id)
					.set('Origin', origin)
					.set('Authorization', 'Bearer a.b.c')
					.send({ action: 'connections' })
			).status,
		).toBe(403);
	}, 60000);
});
