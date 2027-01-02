import { createTeamProject, linkUserToProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { evaluateNrj8nLocalRollout, type Nrj8nLocalRolloutPolicy } from 'n8n-workflow';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-feature-flags'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => vi.unstubAllEnvs());
describe('F25 native mounted feature flags and Ed25519 local rollout SDK', () => {
	it('derives actor/role server-side, issues a scoped policy, matches local Murmur and enforces the durable kill switch', async () => {
		const owner = await createOwner(),
			member = await createMember(),
			stranger = await createMember(),
			project = await createTeamProject(undefined, owner),
			foreign = await createTeamProject(undefined, owner);
		await linkUserToProject(member, project, 'project:admin');
		const a = server.authAgentFor(owner, { noRest: true }),
			b = server.authAgentFor(member, { noRest: true }),
			other = server.authAgentFor(stranger, { noRest: true });
		const route = '/api/v2/nrj8n/r16-feature-flags-controlled-rollout-sdk/',
			path = route + project.id;
		const flag = {
			flagKey: 'feature.beta',
			rolloutPercent: 100,
			requiredAudiences: ['project-role:project:admin'],
			variants: [{ key: 'control', weightPercent: 100 }],
		};
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await a.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await a.get(path)).status).toBe(503);
			return;
		}
		expect((await other.get(path)).status).toBe(403);
		const create = await a
			.post(path)
			.set('Idempotency-Key', 'create')
			.send({ schemaVersion: 1, flag });
		expect(create.status).toBe(201);
		expect(create.body.data).toMatchObject({
			status: 'paused',
			version: 1,
			algorithm: 'murmur3-x86-32-v1',
		});
		const id = String(create.body.data.id),
			url = path + '/' + id;
		expect((await a.get(route + foreign.id + '/' + id)).status).toBe(404);
		const evaluate = async (actor: typeof a) =>
			await actor.post(path + '/evaluate').send({ schemaVersion: 1, key: flag.flagKey });
		expect((await evaluate(b)).body.data.enabled).toBe(false);
		expect(
			(
				await b
					.post(path + '/evaluate')
					.send({ schemaVersion: 1, key: flag.flagKey, subject: 'owner' })
			).status,
		).toBe(400);
		expect(
			(
				await a
					.patch(url)
					.set('Idempotency-Key', 'resume')
					.send({ schemaVersion: 1, change: { action: 'resume', version: 1 } })
			).status,
		).toBe(200);
		const pair = generateKeyPairSync('ed25519');
		vi.stubEnv(
			'NRJ8N_F25_SDK_PRIVATE_B64',
			Buffer.from(pair.privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64'),
		);
		vi.stubEnv(
			'NRJ8N_F25_SDK_PUBLIC_B64',
			Buffer.from(pair.publicKey.export({ type: 'spki', format: 'pem' })).toString('base64'),
		);
		const issued = await b.get(path + '/sdk/' + flag.flagKey);
		expect(issued.status).toBe(200);
		expect(issued.headers['cache-control']).toBe('no-store');
		expect(issued.body.data.available).toBe(true);
		const receipt = issued.body.data,
			payload = JSON.parse(Buffer.from(receipt.payload, 'base64url').toString('utf8')) as {
				policy: Nrj8nLocalRolloutPolicy;
				issuedAtMs: number;
				expiresAtMs: number;
				keyId: string;
			};
		expect(
			verify(
				null,
				Buffer.from(receipt.payload),
				createPublicKey({
					key: Buffer.from(receipt.publicKey, 'base64url'),
					type: 'spki',
					format: 'der',
				}),
				Buffer.from(receipt.signature, 'base64url'),
			),
		).toBe(true);
		expect(payload.policy).toMatchObject({
			tenantId: project.id,
			actorId: member.id,
			flagKey: flag.flagKey,
			version: 2,
			algorithm: 'murmur3-x86-32-v1',
		});
		expect(payload.expiresAtMs - payload.issuedAtMs).toBe(2000);
		expect((await evaluate(b)).body.data).toMatchObject(evaluateNrj8nLocalRollout(payload.policy));
		expect(
			(
				await a
					.patch(url)
					.set('Idempotency-Key', 'kill')
					.send({ schemaVersion: 1, change: { action: 'kill', version: 2 } })
			).status,
		).toBe(200);
		expect((await evaluate(b)).body.data).toMatchObject({
			enabled: false,
			reason: 'killed',
			version: 3,
		});
		expect((await b.get(path + '/sdk/' + flag.flagKey)).body.data.available).toBe(false);
		expect(
			(
				await a
					.patch(url)
					.set('Idempotency-Key', 'stale')
					.send({ schemaVersion: 1, change: { action: 'resume', version: 2 } })
			).status,
		).toBe(409);
	}, 90000);
});
