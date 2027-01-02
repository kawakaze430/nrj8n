import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createCipheriv,
	generateKeyPairSync,
	randomBytes,
	randomUUID,
	sign,
	verify,
} from 'node:crypto';
import { vi } from 'vitest';
import {
	r08DecisionBytes,
	r08RequestBytes,
	r08RequestDigest,
	type R08VaultDecision,
	type R08VaultRequest,
} from '@/services/nrj8n-r08-vault-authority';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-zk-vault'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
describe('F18 mounted sealed vault with signed live R08 check', () => {
	it('rejects forged, replayed, expired, cross-tenant and unavailable decisions; stores only authenticated ciphertext', async () => {
		const owner = await createOwner(),
			other = await createMember(),
			project = await createTeamProject(undefined, owner),
			id = randomUUID(),
			secret = 'fixture-only-秘密',
			key = randomBytes(32);
		const path = '/api/v2/nrj8n/r08-zero-knowledge-e2ee-sensitive-vault-mode/' + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const sealed = (version: number, keyVersion = 1) => {
			const nonce = randomBytes(12),
				cipher = createCipheriv('aes-256-gcm', key, nonce);
			cipher.setAAD(
				Buffer.from(JSON.stringify(['nrj8n-vault-v1', project.id, id, keyVersion, version])),
			);
			return {
				algorithm: 'aes-256-gcm',
				keyVersion,
				nonceHex: nonce.toString('hex'),
				ciphertextHex: Buffer.concat([
					cipher.update(secret, 'utf8'),
					cipher.final(),
					cipher.getAuthTag(),
				]).toString('hex'),
			};
		};
		const initial = { vaultId: id, ...sealed(1) };
		const create = async (key: string, value: unknown = initial) =>
			await actor.post(path).set('Idempotency-Key', key).send({ schemaVersion: 1, sealed: value });
		expect((await server.restlessAgent.get(path + '/' + id)).status).toBe(401);
		expect((await actor.get(path + '/' + id).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await create('sqlite')).status).toBe(503);
			return;
		}
		const serverSigner = generateKeyPairSync('ed25519'),
			provider = generateKeyPairSync('ed25519');
		vi.stubEnv(
			'NRJ8N_F18_SECRET_REQUEST',
			serverSigner.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
		);
		vi.stubEnv(
			'NRJ8N_F18_R08_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{
						tenantId: project.id,
						origin: 'https://r08-fixture.example',
						requestKeyId: 'host-key',
						requestKeyEnv: 'NRJ8N_F18_SECRET_REQUEST',
						providerKeyId: 'r08-key',
						providerPublicKeyPem: provider.publicKey
							.export({ format: 'pem', type: 'spki' })
							.toString(),
						policyRevision: 'policy-1',
					},
				],
			}),
		);
		let mode = 'allow',
			last: { decision: R08VaultDecision; signature: string } | undefined;
		const nonces = new Set<string>();
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (source, init) => {
			expect(String(source)).toBe(
				'https://r08-fixture.example/v1/contracts/auth/rebac/vault-check',
			);
			expect(init?.redirect).toBe('error');
			expect(String(init?.body)).not.toContain(secret);
			expect(String(init?.body)).not.toContain(initial.ciphertextHex);
			const envelope = JSON.parse(String(init?.body)) as {
					request: R08VaultRequest;
					signature: string;
				},
				r = envelope.request;
			expect(
				verify(
					null,
					r08RequestBytes(r),
					serverSigner.publicKey,
					Buffer.from(envelope.signature, 'hex'),
				),
			).toBe(true);
			expect(r.tenantId).toBe(project.id);
			expect(r.actorId).toBe(owner.id);
			expect(r.vaultId).toBe(id);
			expect(nonces.has(r.nonce)).toBe(false);
			nonces.add(r.nonce);
			if (mode === 'outage') return new Response(null, { status: 503 });
			if (mode === 'replay' && last) return new Response(JSON.stringify(last));
			const decision: R08VaultDecision = {
				schemaVersion: 1,
				contract: 'contracts.auth.rebac.grpc.v1',
				tenantId: mode === 'wrong-tenant' ? 'foreign' : r.tenantId,
				actorId: r.actorId,
				vaultId: r.vaultId,
				action: r.action,
				nonce: r.nonce,
				requestDigest: r08RequestDigest(r),
				policyRevision: r.policyRevision,
				relationshipRevision: 'rev-1',
				decisionId: randomUUID(),
				allowed: mode !== 'deny',
				issuedAtMs: r.issuedAtMs,
				expiresAtMs: mode === 'expired' ? r.issuedAtMs - 1 : r.expiresAtMs,
				keyId: 'r08-key',
			};
			const signature =
				mode === 'forged'
					? '0'.repeat(128)
					: sign(null, r08DecisionBytes(decision), provider.privateKey).toString('hex');
			const out = { decision, signature };
			if (mode === 'allow') last = out;
			return new Response(JSON.stringify(out));
		});
		expect((await create('plaintext', { ...initial, plaintext: secret })).status).toBe(400);
		const created = await create('create');
		expect(created.status).toBe(201);
		expect(JSON.stringify(created.body)).not.toContain(initial.ciphertextHex);
		expect((await create('create')).status).toBe(200);
		expect((await stranger.get(path + '/' + id)).status).toBe(403);
		for (const m of ['forged', 'wrong-tenant', 'expired', 'replay', 'outage']) {
			mode = m;
			const denied = await actor.get(path + '/' + id);
			expect(denied.status).toBe(503);
			expect(JSON.stringify(denied.body)).not.toContain(initial.ciphertextHex);
		}
		mode = 'deny';
		expect((await actor.get(path + '/' + id)).status).toBe(403);
		mode = 'allow';
		const read = await actor.get(path + '/' + id);
		expect(read.body.data).toMatchObject(initial);
		const updated = await actor
			.patch(path + '/' + id)
			.set('Idempotency-Key', 'update')
			.send({ schemaVersion: 1, sealed: { version: 1, ...sealed(2) } });
		expect(updated.body.data.version).toBe(2);
		const revoked = await actor
			.post(path + '/' + id + '/revoke')
			.set('Idempotency-Key', 'revoke')
			.send({ schemaVersion: 1, version: 2 });
		expect(revoked.body.data).toMatchObject({ status: 'revoked', version: 3 });
		expect((await actor.get(path + '/' + id)).status).toBe(404);
	}, 90000);
});
