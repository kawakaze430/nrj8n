import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	CredentialVaultService,
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	qualifyNrj8nTable,
} from 'n8n-core';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { vi } from 'vitest';
import { ConfiguredNrj8nVaultKeys } from '@/credentials/nrj8n-vault-key-provider';
import { signKmsRequest, type KmsKeyReference } from '@/credentials/nrj8n-aws-kms-wrapper';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-credential-vault'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => {
	vi.unstubAllEnvs();
	vi.unstubAllGlobals();
});
const route = (projectId: string) =>
	'/api/v2/nrj8n/credential-vault-oauth-broker/' + projectId + '/vault';
const ref = (id: string, uuid: string): KmsKeyReference => ({
	id,
	kind: 'aws-kms',
	keyArn: 'arn:aws:kms:us-east-1:111122223333:key/' + uuid,
	region: 'us-east-1',
});
const credentials = { accessKeyId: 'AKIAEXAMPLEKEY1234567', secretAccessKey: 'a'.repeat(40) };
describe('Native F07 non-exportable KMS credential wrapping', () => {
	it('writes only ciphertext through mounted API, binds remote DEKs, rotates keys, fails closed and revokes without KMS', async () => {
		const owner = await createOwner(),
			stranger = await createMember(),
			first = await createTeamProject(undefined, owner),
			second = await createTeamProject(undefined, owner);
		const a = server.authAgentFor(owner, { noRest: true }),
			b = server.authAgentFor(stranger, { noRest: true });
		const r1 = ref('kms-v1', '11111111-1111-4111-8111-111111111111'),
			r2 = ref('kms-v2', '22222222-2222-4222-8222-222222222222'),
			r3 = ref('kms-other', '33333333-3333-4333-8333-333333333333');
		const config = {
			version: 1,
			requestKeyEnv: 'NRJ8N_F07_KEY_KMS_TEST_REQUEST',
			tenants: [
				{ tenantId: first.id, activeKeyId: r1.id, keys: [r1, r2], providers: ['service-key'] },
				{ tenantId: second.id, activeKeyId: r3.id, keys: [r3], providers: ['service-key'] },
			],
		};
		vi.stubEnv('NRJ8N_F07_KEY_KMS_TEST_REQUEST', randomBytes(32).toString('hex'));
		vi.stubEnv('AWS_ACCESS_KEY_ID', credentials.accessKeyId);
		vi.stubEnv('AWS_SECRET_ACCESS_KEY', credentials.secretAccessKey);
		vi.stubEnv('AWS_SESSION_TOKEN', undefined);
		vi.stubEnv('NRJ8N_F07_KEYRING', JSON.stringify(config));
		const materials = new Map([r1, r2, r3].map((r) => [r.keyArn, randomBytes(32)]));
		const wireCalls: Array<{
			operation: string;
			keyArn: string;
			tenant: string;
			revision: string;
		}> = [];
		let mode: 'ok' | 'outage' | 'wrong-key' = 'ok';
		vi.stubGlobal(
			'fetch',
			vi.fn<typeof fetch>().mockImplementation(async (url, init) => {
				const headers = new Headers(init?.headers),
					body = String(init?.body),
					request = JSON.parse(body) as {
						KeyId: string;
						EncryptionAlgorithm: string;
						EncryptionContext: Record<string, string>;
						Plaintext?: string;
						CiphertextBlob?: string;
					};
				const operation =
					headers.get('x-amz-target') === 'TrentService.Encrypt' ? 'Encrypt' : 'Decrypt';
				const reference = [r1, r2, r3].find((r) => r.keyArn === request.KeyId);
				expect(reference).toBeDefined();
				const stamp = headers.get('x-amz-date') ?? '',
					date = new Date(
						stamp.replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/, '$1-$2-$3T$4:$5:$6Z'),
					);
				const expected = signKmsRequest(reference!, credentials, operation, body, date);
				expect(String(url)).toBe(expected.url);
				expect(headers.get('authorization')).toBe(expected.headers.authorization);
				expect(init?.redirect).toBe('error');
				expect(request.EncryptionAlgorithm).toBe('SYMMETRIC_DEFAULT');
				const ctx = request.EncryptionContext;
				expect(ctx).toMatchObject({
					protocol: 'nrj8n-vault-kms-v1',
					purpose: 'dek',
					keyId: reference!.id,
					provider: 'service-key',
				});
				wireCalls.push({
					operation,
					keyArn: request.KeyId,
					tenant: ctx.tenant,
					revision: ctx.revision,
				});
				if (mode === 'outage') return new Response('unavailable', { status: 503 });
				const material = materials.get(request.KeyId)!,
					aad = Buffer.from(JSON.stringify(ctx));
				let result: Record<string, unknown>;
				if (operation === 'Encrypt') {
					const dek = Buffer.from(request.Plaintext ?? '', 'base64');
					expect(dek.length).toBe(32);
					const iv = randomBytes(12),
						cipher = createCipheriv('aes-256-gcm', material, iv);
					cipher.setAAD(aad);
					const blob = Buffer.concat([iv, cipher.update(dek), cipher.final(), cipher.getAuthTag()]);
					dek.fill(0);
					result = { CiphertextBlob: blob.toString('base64') };
				} else {
					try {
						const blob = Buffer.from(request.CiphertextBlob ?? '', 'base64'),
							decipher = createDecipheriv('aes-256-gcm', material, blob.subarray(0, 12));
						decipher.setAAD(aad);
						decipher.setAuthTag(blob.subarray(-16));
						const dek = Buffer.concat([decipher.update(blob.subarray(12, -16)), decipher.final()]);
						result = { Plaintext: dek.toString('base64') };
						dek.fill(0);
					} catch {
						return new Response('invalid context', { status: 400 });
					}
				}
				return new Response(
					JSON.stringify({
						...result,
						KeyId: mode === 'wrong-key' ? r3.keyArn : request.KeyId,
						EncryptionAlgorithm: 'SYMMETRIC_DEFAULT',
					}),
					{ headers: { 'content-type': 'application/x-amz-json-1.1' } },
				);
			}),
		);
		const input = {
			schemaVersion: 1,
			credential: {
				credentialName: 'KMS fixture',
				provider: 'service-key',
				secretValue: 'KMS-private-secret-fixture',
				oauthScopes: ['read'],
			},
		};
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect((await a.get(route(first.id))).status).toBe(503);
			return;
		}
		expect((await b.get(route(first.id))).status).toBe(403);
		const url = route(first.id),
			created = await a.post(url).set('Idempotency-Key', 'kms-create').send(input);
		expect(created.status).toBe(201);
		const id = String(created.body.data.id);
		expect(JSON.stringify(created.body)).not.toContain(input.credential.secretValue);
		expect(created.body.data).not.toHaveProperty('envelope');
		expect((await a.get(route(second.id) + '/' + id)).status).toBe(404);
		expect((await a.get(url + '/' + id + '/secret')).status).toBe(404);
		{
			const prefix = Container.get(DatabaseConfig).tablePrefix;
			const db = createNrj8nQueryExecutor(
				{
					async query(sql, params, structured) {
						const runner = source.createQueryRunner();
						try {
							return await runner.query(sql, params, structured);
						} finally {
							await runner.release();
						}
					},
				},
				prefix,
			);
			const keys = new ConfiguredNrj8nVaultKeys(
				JSON.stringify(config),
				(name) => process.env[name],
			);
			await expect(keys.activeKey(first.id)).rejects.toMatchObject({
				code: 'VAULT_KEY_UNAVAILABLE',
			});
			expect(await keys.resolveKey(first.id, r1.id)).toBeNull();
			expect(await keys.resolveWrapper(second.id, r1.id)).toBeNull();
			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				tablePrefix: prefix,
				createRunner: () => source.createQueryRunner(),
			});
			const p = { tenantId: first.id, actorId: owner.id },
				requestKey = keys.requestKey();
			const service = new CredentialVaultService(
				db,
				coordinator,
				async (principal) => principal.tenantId === first.id && principal.actorId === owner.id,
				keys,
				requestKey,
			);
			requestKey.fill(0);
			try {
				const secret = await service.resolveSecretForWorker(p, id);
				expect(secret.toString()).toBe(input.credential.secretValue);
				secret.fill(0);
				expect(
					wireCalls.some(
						(call) =>
							call.operation === 'Decrypt' &&
							call.keyArn === r1.keyArn &&
							call.tenant === first.id &&
							call.revision === '1',
					),
				).toBe(true);
				mode = 'wrong-key';
				await expect(service.resolveSecretForWorker(p, id)).rejects.toMatchObject({
					code: 'VAULT_KEY_UNAVAILABLE',
				});
				mode = 'ok';
				config.tenants[0].activeKeyId = r2.id;
				vi.stubEnv('NRJ8N_F07_KEYRING', JSON.stringify(config));
				const rotate = {
					schemaVersion: 1,
					credential: {
						action: 'rotate',
						version: 1,
						newSecretValue: 'KMS-rotated-secret',
						expiresInSeconds: 3600,
					},
				};
				mode = 'outage';
				expect(
					(
						await a
							.patch(url + '/' + id)
							.set('Idempotency-Key', 'rotate')
							.send(rotate)
					).status,
				).toBe(503);
				expect((await a.get(url + '/' + id)).body.data.version).toBe(1);
				mode = 'ok';
				const rotated = await a
					.patch(url + '/' + id)
					.set('Idempotency-Key', 'rotate')
					.send(rotate);
				expect(rotated.status).toBe(200);
				expect(rotated.body.data.version).toBe(2);
				const secondSecret = await service.resolveSecretForWorker(p, id);
				expect(secondSecret.toString()).toBe('KMS-rotated-secret');
				secondSecret.fill(0);
				expect(
					wireCalls.some(
						(call) =>
							call.operation === 'Decrypt' && call.keyArn === r2.keyArn && call.revision === '2',
					),
				).toBe(true);
				const rows = await db.query<{ payload_json: unknown }>(
					`SELECT payload_json FROM ${qualifyNrj8nTable(db, 'nrj8n_core_f07_state_f07')} WHERE tenant_id=$1 AND id=$2`,
					[first.id, id],
				);
				expect(rows.rows[0].payload_json).toMatchObject({
					revision: 2,
					envelope: { keyId: 'kms-v2', wrappedKey: { kind: 'aws-kms-v1' } },
				});
				expect(JSON.stringify(rows.rows[0])).not.toContain('KMS-rotated-secret');
				mode = 'outage';
				const revoked = await a
					.patch(url + '/' + id)
					.set('Idempotency-Key', 'revoke')
					.send({ schemaVersion: 1, credential: { action: 'revoke', version: 2 } });
				expect(revoked.status).toBe(200);
				expect(revoked.body.data.status).toBe('revoked');
				await expect(service.resolveSecretForWorker(p, id)).rejects.toMatchObject({
					code: 'VAULT_UNAVAILABLE',
				});
				expect(wireCalls.every((call) => call.tenant === first.id)).toBe(true);
			} finally {
				service.dispose();
			}
		}
	}, 90000);
});
