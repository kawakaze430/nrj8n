import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { ErrorReporter } from 'n8n-core';
import { vi } from 'vitest';
import {
	geoDigest,
	signRegionalHealth,
	type RegionalHealth,
	type RegionalTopology,
} from 'n8n-core';
import { generateKeyPairSync } from 'node:crypto';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envKey = 'NRJ8N_REGIONAL_PROFILES';
const original = process.env[envKey];
beforeEach(async () => {
	delete process.env[envKey];
	await testDb.truncate(['User', 'Project']);
});
afterEach(() => {
	vi.restoreAllMocks();
	if (original === undefined) delete process.env[envKey];
	else process.env[envKey] = original;
});

describe('F36 authenticated public-path regional control surface', () => {
	test('checks native project relationship, deployment grant, exact body and signed route evidence', async () => {
		const [owner, other] = await Promise.all([createOwner(), createMember()]);
		const project = await createTeamProject(undefined, owner),
			tenantId = project.id,
			path = '/api/v2/nrj8n/active-active-multi-region-geo-replication/' + tenantId + '/directory',
			agent = server.authAgentFor(owner, { noRest: true });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await server.authAgentFor(other, { noRest: true }).get(path)).status).toBe(403);
		expect((await agent.get(path).set('x-tenant-id', 'bad')).status).toBe(403);
		expect((await agent.get(path)).status).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const signer = generateKeyPairSync('ed25519');
		const topology: RegionalTopology = {
			tenantId,
			workspaceId: tenantId,
			directoryId: 'directory',
			epoch: 1,
			homeRegion: 'us-east-1',
			activeRegions: ['eu-central-1', 'us-east-1'],
			residencyRegions: ['eu-central-1', 'us-east-1'],
			endpoints: { 'us-east-1': 'home-ref', 'eu-central-1': 'eu-ref' },
			maxLagMs: 50,
			metadataMultiwriter: false,
			policy: 'home-region-wins',
		};
		const grant = (action: string, targets: string[] = []) => ({
			actorId: owner.id,
			action,
			allowDirectory: targets.length === 0,
			targets,
		});
		process.env[envKey] = JSON.stringify({
			directories: [
				{
					tenantId,
					workspaceId: tenantId,
					directoryId: 'directory',
					profiles: [{ profileRef: 'profile', topology }],
					grants: [
						grant('configure'),
						grant('read'),
						grant('observe', ['edge']),
						grant('route', ['edge']),
					],
					keys: [
						{
							region: 'us-east-1',
							keyId: 'edge-key',
							purpose: 'health',
							edgeRef: 'edge',
							publicKeyPem: signer.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
							expiresAtMs: Date.now() + 60000,
						},
					],
				},
			],
		});
		const invalid = await agent.post(path).send({
			action: 'create',
			idempotencyKey: 'fake',
			profileRef: 'profile',
			simulatedEdgeTtfbMs: 1,
		});
		expect(invalid.status).toBe(400);
		const reported = vi.spyOn(Container.get(ErrorReporter), 'error');
		const created = await agent
			.post(path)
			.send({ action: 'create', idempotencyKey: 'real', profileRef: 'profile' });
		expect(
			created.status,
			JSON.stringify({
				body: created.body,
				errors: reported.mock.calls.map(([error]) =>
					error instanceof Error ? error.stack : String(error),
				),
			}),
		).toBe(200);
		expect(created.body.data.result.topologyDigest).toBe(geoDigest(topology));
		expect((await agent.get(path)).body.data.topology.tenantId).toBe(tenantId);
		expect(
			(await agent.post(path).send({ action: 'route-read', edgeRef: 'forbidden-edge' })).status,
		).toBe(404);
		expect((await agent.post(path).send({ action: 'route-read', edgeRef: 'edge' })).status).toBe(
			409,
		);
		const observation: RegionalHealth = {
			topologyDigest: geoDigest(topology),
			epoch: 1,
			region: 'us-east-1',
			edgeRef: 'edge',
			endpointRef: 'home-ref',
			observedAtMs: Date.now(),
			replicationLagMs: 5,
			healthy: true,
			ttfbSamplesMs: Array.from({ length: 20 }, (_, i) => 10 + i),
			keyId: 'edge-key',
		};
		const measured = await agent.post(path).send({
			action: 'observe',
			idempotencyKey: 'obs',
			evidence: { observation, signature: signRegionalHealth(observation, signer.privateKey) },
		});
		expect(measured.status).toBe(200);
		const selected = await agent.post(path).send({ action: 'route-read', edgeRef: 'edge' });
		expect(selected.status).toBe(200);
		expect(selected.body.data).toMatchObject({
			region: 'us-east-1',
			p95Ms: 28,
			edgeTargetMet: true,
			degradedFallbackUsed: true,
		});
		expect(
			(await agent.post(path).send({ action: 'route-write', edgeRef: 'edge', fence: {} })).status,
		).toBe(404);
		expect((await agent.get(path.replace('/directory', '/undeclared'))).status).toBe(404);
	});
});
