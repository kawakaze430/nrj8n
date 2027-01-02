import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	ErrorReporter,
	connectorDigest,
	signConnectorObservation,
	type ConnectorContract,
	type ConnectorObservation,
} from 'n8n-core';
import { generateKeyPairSync } from 'node:crypto';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { createCredentials } from './shared/db/credentials';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envKey = 'NRJ8N_CONNECTOR_AUTHORITY',
	original = process.env[envKey];
beforeEach(async () => {
	delete process.env[envKey];
	await testDb.truncate(['User', 'Project', 'CredentialsEntity']);
});
afterEach(() => {
	vi.restoreAllMocks();
	if (original === undefined) delete process.env[envKey];
	else process.env[envKey] = original;
});
describe('F49 native scoped connector health API', () => {
	test('enforces native project and credential access, stores signed evidence, and returns no credential or signer secrets', async () => {
		const [owner, member, stranger] = await Promise.all([
				createOwner(),
				createMember(),
				createMember(),
			]),
			project = await createTeamProject(undefined, member),
			otherProject = await createTeamProject(undefined, stranger);
		const credential = await createCredentials(
				{ name: 'fixture', type: 'slackApi', data: '' },
				project,
			),
			otherCredential = await createCredentials(
				{ name: 'other', type: 'slackApi', data: '' },
				otherProject,
			),
			connectionRef = 'slack:' + credential.id,
			otherConnectionRef = 'slack:' + otherCredential.id;
		const prefix = '/api/v2/nrj8n/tier1-certified-connector-matrix/' + project.id + '/',
			path = prefix + encodeURIComponent(connectionRef),
			otherPath = prefix + encodeURIComponent(otherConnectionRef),
			agent = server.authAgentFor(member, { noRest: true });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await server.authAgentFor(stranger, { noRest: true }).get(path)).status).toBe(403);
		expect((await agent.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		expect((await agent.get(path)).status).toBe(503);
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const keys = generateKeyPairSync('ed25519'),
			contract: ConnectorContract = {
				tenantId: project.id,
				workspaceId: project.id,
				connectionRef,
				connectorId: 'slack',
				apiVersion: 'api-v1',
				contractRevision: 'rev',
				suiteDigest: connectorDigest('suite'),
				caseIds: ['auth', 'schema', 'read'],
				credentialRef: credential.id,
				keyScope: 'key-scope',
			},
			other = { ...contract, connectionRef: otherConnectionRef, credentialRef: otherCredential.id };
		process.env[envKey] = JSON.stringify({
			profiles: [
				{ profileRef: 'profile', contract },
				{ profileRef: 'other-profile', contract: other },
			],
			grants: [
				{
					tenantId: project.id,
					workspaceId: project.id,
					actorId: member.id,
					connectionRef,
					actions: ['configure', 'observe', 'read', 'reserve', 'deprecate'],
				},
				{
					tenantId: project.id,
					workspaceId: project.id,
					actorId: member.id,
					connectionRef: otherConnectionRef,
					actions: ['configure', 'observe', 'read'],
				},
			],
			keys: [
				{
					tenantId: project.id,
					workspaceId: project.id,
					keyScope: 'key-scope',
					keyId: 'key',
					state: 'active',
					pem: keys.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
					expiresAtMs: Date.now() + 3600000,
				},
			],
			cohorts: [],
		});
		const register = {
			workspaceId: project.id,
			connectionRef,
			connectorId: 'slack',
			profileRef: 'profile',
			version: 0,
		};
		const reported = vi.spyOn(Container.get(ErrorReporter), 'error');
		const made = await agent
			.post(path)
			.send({ action: 'register', idempotencyKey: 'register', input: register });
		expect(
			made.status,
			JSON.stringify({
				body: made.body,
				errors: reported.mock.calls.map(([error]) =>
					error instanceof Error ? error.stack : String(error),
				),
			}),
		).toBe(200);
		expect(
			(
				await agent
					.post(otherPath)
					.send({
						action: 'register',
						idempotencyKey: 'wrong-credential',
						input: { ...register, connectionRef: otherConnectionRef, profileRef: 'other-profile' },
					})
			).status,
		).toBe(404);
		expect((await agent.get(path)).body.data.health).toBe('unavailable');
		const now = Date.now(),
			observation: ConnectorObservation = {
				contractDigest: connectorDigest(contract),
				tenantId: project.id,
				workspaceId: project.id,
				connectionRef,
				connectorId: 'slack',
				suiteDigest: contract.suiteDigest,
				caseResults: contract.caseIds.map((caseId) => ({ caseId, outcome: 'pass', latencyMs: 12 })),
				rateLimit: { windowId: 'window', limit: 100, remaining: 3, resetAtMs: now + 60000 },
				observedAtMs: now,
				runId: 'nightly-1',
				keyId: 'key',
			};
		const observed = await agent
			.post(path)
			.send({
				action: 'observe',
				idempotencyKey: 'observe',
				input: {
					body: observation,
					signature: signConnectorObservation(observation, keys.privateKey),
				},
			});
		expect(observed.status).toBe(200);
		const health = await agent.get(path);
		expect(health.status).toBe(200);
		expect(health.body.data).toMatchObject({
			connectorId: 'slack',
			health: 'observed-healthy',
			passRate: 1,
			rateLimit: { remaining: 3 },
		});
		expect(health.body.data).not.toHaveProperty('credentialRef');
		expect(health.body.data).not.toHaveProperty('keyScope');
		expect(health.body.data).not.toHaveProperty('signature');
		expect(
			(
				await agent
					.post(path)
					.send({
						action: 'reserve',
						idempotencyKey: 'reserve',
						input: { operationId: 'op', requestDigest: connectorDigest('op'), units: 3 },
					})
			).status,
		).toBe(200);
		expect((await agent.get(path)).body.data.health).toBe('rate-limited');
		expect(
			(
				await agent
					.post(path)
					.send({
						action: 'reserve',
						idempotencyKey: 'too-many',
						input: {
							operationId: 'too-many',
							requestDigest: connectorDigest('too-many'),
							units: 1,
						},
					})
			).status,
		).toBe(429);
		expect(
			(
				await agent
					.post(path)
					.send({
						action: 'deprecate',
						idempotencyKey: 'deprecate',
						input: { version: 1, action: 'deprecate-to-mcp' },
					})
			).status,
		).toBe(200);
		expect((await agent.get(path)).body.data.health).toBe('deprecated-to-mcp');
		// The instance owner has native access but no deployment-specific grant.
		expect((await server.authAgentFor(owner, { noRest: true }).get(path)).status).toBe(404);
	});
});
