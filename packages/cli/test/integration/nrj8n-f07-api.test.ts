import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig, SsrfProtectionConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomBytes } from 'node:crypto';
import { vi } from 'vitest';
import { createNrj8nQueryExecutor } from 'n8n-core';
import { Nrj8nOAuthBrokerHost } from '@/credentials/nrj8n-oauth-broker-host';
import { OauthService } from '@/oauth/oauth.service';
import { ConfiguredNrj8nVaultKeys } from '@/credentials/nrj8n-vault-key-provider';

import { getCredentialById, saveCredential } from './shared/db/credentials';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
import { OAuth2Api } from 'n8n-nodes-base/credentials/OAuth2Api.credentials';
import { LoadNodesAndCredentials } from '@/load-nodes-and-credentials';

const server = setupTestServer({
	endpointGroups: ['nrj8n-credential-vault'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => {
	await testDb.truncate(['User', 'Project']);
	Container.get(LoadNodesAndCredentials).loaded.credentials.oAuth2Api = {
		type: new OAuth2Api(),
		sourcePath: '',
	};
});
afterEach(() => vi.unstubAllEnvs());

const root = (projectId: string) =>
	'/api/v2/nrj8n/credential-vault-oauth-broker/' + projectId + '/vault';
const tenant = (tenantId: string, keySuffix: string) => ({
	tenantId,
	activeKeyId: 'v1',
	keys: [
		{ id: 'v1', env: 'NRJ8N_F07_KEY_' + keySuffix + '_V1' },
		{ id: 'v2', env: 'NRJ8N_F07_KEY_' + keySuffix + '_V2' },
	],
	providers: ['service-key'],
});
const ring = (...tenants: ReturnType<typeof tenant>[]) => ({
	version: 1,
	requestKeyEnv: 'NRJ8N_F07_KEY_TEST_REQUEST',
	tenants,
});
function setupKeys(first: string, second: string) {
	const config = ring(tenant(first, 'A'), tenant(second, 'B'));
	for (const name of [
		config.requestKeyEnv,
		...config.tenants.flatMap((t) => t.keys.map((key) => key.env)),
	]) {
		vi.stubEnv(name, randomBytes(32).toString('hex'));
	}
	vi.stubEnv('NRJ8N_F07_KEYRING', JSON.stringify(config));
	return config;
}
const input = {
	schemaVersion: 1,
	credential: {
		credentialName: 'Private service fixture',
		provider: 'service-key',
		secretValue: 'never-in-api-or-db-plaintext-fixture',
		oauthScopes: ['read'],
	},
};

describe('F07 native project vault endpoint', () => {
	it('rejects unauthenticated, unauthorized, spoofed and unversioned calls', async () => {
		const [owner, stranger] = await Promise.all([createOwner(), createMember()]);
		const project = await createTeamProject(undefined, owner);
		const agent = server.authAgentFor(owner, { noRest: true });
		expect((await server.restlessAgent.get(root(project.id))).status).toBe(401);
		expect(
			(await server.authAgentFor(stranger, { noRest: true }).get(root(project.id))).status,
		).toBe(403);
		expect((await agent.get(root(project.id)).set('x-tenant-id', project.id)).status).toBe(403);
		expect(
			(await agent.post(root(project.id)).set('Idempotency-Key', 'bad').send(input.credential))
				.status,
		).toBe(400);
		expect((await agent.post(root(project.id)).send(input)).status).toBe(400);
	});

	it('persists only encrypted secret and treats project identity, retries, rotation, outage and revocation as real operations', async () => {
		const owner = await createOwner();
		const [first, second] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		const config = setupKeys(first.id, second.id);
		const agent = server.authAgentFor(owner, { noRest: true });
		const url = root(first.id);
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			expect((await agent.get(url)).status).toBe(503);
			return;
		}

		const create = async () =>
			await server
				.authAgentFor(owner, { noRest: true })
				.post(url)
				.set('Idempotency-Key', 'create')
				.send(input);
		const responses = await Promise.all([create(), create(), create()]);
		expect(responses.map((result) => result.status).sort()).toEqual([200, 200, 201]);
		const id = String(responses[0].body.data.id);
		expect(new Set(responses.map((result) => result.body.data.id))).toEqual(new Set([id]));
		expect(responses[0].headers['cache-control']).toBe('no-store');
		expect(JSON.stringify(responses.map((result) => result.body))).not.toContain(
			input.credential.secretValue,
		);
		expect(responses[0].body.data).not.toHaveProperty('envelope');
		expect((await agent.get(root(second.id) + '/' + id)).status).toBe(404);
		expect((await agent.get(url + '/' + id + '/secret')).status).toBe(404);
		expect(
			(
				await agent
					.post(url)
					.set('Idempotency-Key', 'create')
					.send({ ...input, credential: { ...input.credential, secretValue: 'changed' } })
			).status,
		).toBe(409);
		expect(
			(
				await agent
					.post(url)
					.set('Idempotency-Key', 'disallowed')
					.send({ ...input, credential: { ...input.credential, provider: 'not-approved' } })
			).status,
		).toBe(403);
		expect((await agent.get(url + '?limit=201')).status).toBe(400);
		const read = await agent.get(url + '/' + id);
		expect(read.body.data).toMatchObject({
			schemaVersion: 1,
			status: 'active',
			version: 1,
			revision: 1,
		});
		expect((await agent.get(url)).body.data.items).toEqual([expect.objectContaining({ id })]);

		const rotate = {
			schemaVersion: 1,
			credential: {
				action: 'rotate',
				version: 1,
				newSecretValue: 'new-private-fixture',
				expiresInSeconds: 3600,
			},
		};
		config.tenants[0].activeKeyId = 'v2';
		vi.stubEnv('NRJ8N_F07_KEYRING', JSON.stringify(config));
		vi.stubEnv('NRJ8N_F07_KEY_A_V2', '');
		expect(
			(
				await agent
					.patch(url + '/' + id)
					.set('Idempotency-Key', 'rotate')
					.send(rotate)
			).status,
		).toBe(503);
		expect((await agent.get(url + '/' + id)).body.data.version).toBe(1);
		vi.stubEnv('NRJ8N_F07_KEY_A_V2', randomBytes(32).toString('hex'));
		const rotated = await agent
			.patch(url + '/' + id)
			.set('Idempotency-Key', 'rotate')
			.send(rotate);
		expect(rotated.status).toBe(200);
		expect(rotated.body.data).toMatchObject({ version: 2, revision: 2, deduplicated: false });
		expect(
			(
				await agent
					.patch(url + '/' + id)
					.set('Idempotency-Key', 'different')
					.send(rotate)
			).status,
		).toBe(409);
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, true);
					} finally {
						await runner.release();
					}
				},
			},
			Container.get(DatabaseConfig).tablePrefix,
		);
		const table =
			'"' +
			(Container.get(DatabaseConfig).tablePrefix + 'nrj8n_core_f07_state_f07').replace(/"/g, '""') +
			'"';
		const stored = await db.query(
			`SELECT payload_json,audit_checksum FROM ${table} WHERE tenant_id=$1 AND id=$2`,
			[first.id, id],
		);
		expect(JSON.stringify(stored.rows)).toContain('v2');
		expect(JSON.stringify(stored.rows)).not.toContain(rotate.credential.newSecretValue);
		expect(JSON.stringify(stored.rows)).not.toContain(input.credential.secretValue);

		// KEK outage cannot preserve a live secret through revocation; revoke needs no KEK.
		vi.stubEnv('NRJ8N_F07_KEY_A_V2', '');
		const revoked = await agent
			.patch(url + '/' + id)
			.set('Idempotency-Key', 'revoke')
			.send({ schemaVersion: 1, credential: { action: 'revoke', version: 2 } });
		expect(revoked.status).toBe(200);
		expect(revoked.body.data.status).toBe('revoked');
		const stream = await agent.get(url + '/' + id + '/progress');
		expect(stream.status).toBe(200);
		expect(stream.headers['content-type']).toContain('text/event-stream');
		expect(stream.text).toContain('event: progress');
		expect(stream.text).toContain('"status":"revoked"');
		expect(stream.text).not.toContain('envelope');
		expect(stream.text).not.toContain(input.credential.secretValue);
	});

	it('rejects key reference collision, wrong project and key provider substitution', async () => {
		const config = ring(tenant('a', 'A'), tenant('b', 'B'));
		const secrets = new Map<string, string>();
		for (const name of [
			config.requestKeyEnv,
			...config.tenants.flatMap((t) => t.keys.map((key) => key.env)),
		]) {
			secrets.set(name, randomBytes(32).toString('hex'));
		}
		const keys = new ConfiguredNrj8nVaultKeys(JSON.stringify(config), (name) => secrets.get(name));
		expect((await keys.activeKey('a')).id).toBe('v1');
		expect((await keys.resolveKey('b', 'v2'))?.id).toBe('v2');
		expect(await keys.resolveKey('c', 'v1')).toBeNull();
		await expect(keys.activeKey('c')).rejects.toMatchObject({ code: 'VAULT_KEY_UNAVAILABLE' });
		secrets.set(config.tenants[0].keys[0].env, secrets.get(config.requestKeyEnv)!);
		await expect(keys.activeKey('a')).rejects.toMatchObject({ code: 'VAULT_KEY_UNAVAILABLE' });
		config.tenants[1].keys[0].env = config.tenants[0].keys[0].env;
		expect(
			() => new ConfiguredNrj8nVaultKeys(JSON.stringify(config), (name) => secrets.get(name)),
		).toThrow('Credential vault key provider unavailable');
	});
});

describe('F07 native OAuth refresh broker', () => {
	it('requires a real scoped native credential and queues one metadata-only refresh', async () => {
		const owner = await createOwner();
		const stranger = await createMember();
		const [project, other] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		const endpoint = 'https://oauth.example.test/token';
		const credential = await saveCredential(
			{
				name: 'OAuth fixture',
				type: 'oAuth2Api',
				isResolvable: false,
				data: {
					clientId: 'fixture-client',
					clientSecret: 'fixture-secret',
					accessTokenUrl: endpoint,
					oauthTokenData: {
						access_token: 'initial-fixture-token',
						refresh_token: 'initial-refresh-token',
					},
				},
			},
			{ project, role: 'credential:owner' },
		);
		const path = (projectId: string) =>
			'/api/v2/nrj8n/credential-vault-oauth-broker/' + projectId + '/oauth/' + credential.id;
		const agent = server.authAgentFor(owner, { noRest: true });
		const send = async (requestPath: string, key: string) =>
			await agent
				.post(requestPath + '/refresh')
				.set('Idempotency-Key', key)
				.send({ schemaVersion: 1 });
		const source = Container.get(DataSource);
		const ssrf = Container.get(SsrfProtectionConfig);
		const prior = ssrf.enabled;
		vi.stubEnv('NRJ8N_F07_OAUTH_BROKER', 'true');
		ssrf.enabled = true;
		try {
			if (source.options.type !== 'postgres') {
				expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
				expect((await send(path(project.id), 'sqlite')).status).toBe(503);
				return;
			}
			const oauth = Container.get(OauthService);
			const refresh = vi
				.spyOn(oauth, 'refreshOAuth2CredentialById')
				.mockImplementation(async (id, projectId, revision, guard) => {
					expect(id).toBe(credential.id);
					expect(projectId).toBe(project.id);
					expect(revision).toBeUndefined();
					expect(guard?.userId).toBe(owner.id);
					expect(await guard?.authorize()).toBe(true);
					expect(await guard?.authorizeEndpoint?.(endpoint)).toBe(true);
					expect(await guard?.authorizeEndpoint?.(endpoint + '?changed=1')).toBe(false);
					await guard?.onExchangeResult?.('success');
					const previous = await getCredentialById(id);
					if (!previous || !guard?.persistReceipt) throw Error('Native fixture missing.');
					await oauth.encryptAndSaveData(
						previous,
						{
							oauthTokenData: {
								access_token: 'private-fixture-token',
								refresh_token: 'replacement-refresh',
								n8n_expires_at: 2_000_000_000_000,
							},
						},
						[],
						true,
						async (manager) => await guard.persistReceipt!(manager, 2_000_000_000_000, 'stored'),
					);
					return {
						headers: { Authorization: 'Bearer private-fixture-token' },
						expiresAt: 2_000_000_000_000,
					};
				});
			expect(
				(
					await server.restlessAgent
						.post(path(project.id) + '/refresh')
						.set('Idempotency-Key', 'bad')
						.send({ schemaVersion: 1 })
				).status,
			).toBe(401);
			expect(
				(
					await server
						.authAgentFor(stranger, { noRest: true })
						.post(path(project.id) + '/refresh')
						.set('Idempotency-Key', 'bad')
						.send({ schemaVersion: 1 })
				).status,
			).toBe(403);
			expect((await send(path(other.id), 'foreign')).status).toBe(403);
			const responses = await Promise.all([
				send(path(project.id), 'once'),
				send(path(project.id), 'once'),
				send(path(project.id), 'once'),
			]);
			expect(responses.map((r) => r.status).sort()).toEqual([200, 200, 202]);
			const id = String(responses[0].body.data.id);
			expect(new Set(responses.map((r) => r.body.data.id))).toEqual(new Set([id]));
			expect((await send(path(project.id), 'duplicate-target')).status).toBe(409);
			expect(refresh).not.toHaveBeenCalled();
			const broker = Container.get(Nrj8nOAuthBrokerHost).context().broker;
			const actor = { tenantId: project.id, actorId: owner.id };
			await Promise.all(
				Array.from({ length: 8 }, async () => await broker.dispatch(actor, credential.id, id)),
			);
			expect(refresh).toHaveBeenCalledTimes(1);
			const read = await agent.get(path(project.id) + '/jobs/' + id);
			expect(read.status).toBe(200);
			expect(read.body.data).toMatchObject({
				status: 'succeeded',
				version: 3,
				expiresAt: 2_000_000_000_000,
			});
			expect(JSON.stringify(read.body)).not.toContain('private-fixture-token');
			expect((await send(path(project.id), 'cooldown')).status).toBe(409);
			const progress = await agent.get(path(project.id) + '/jobs/' + id + '/progress');
			expect(progress.status).toBe(200);
			expect(progress.text).toContain('succeeded');
			expect(progress.text).not.toContain('private-fixture-token');
			refresh.mockRestore();
		} finally {
			ssrf.enabled = prior;
			vi.unstubAllEnvs();
		}
	});
});
