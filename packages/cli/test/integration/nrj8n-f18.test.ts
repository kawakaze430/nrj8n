import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	ZkE2eeVaultService,
	PostgresNrj8nOutbox,
	type ZkVaultAuthority,
	ZK_VAULT_EVENT_TYPE,
} from 'n8n-core';
import { randomUUID, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';

describe('F18 real PostgreSQL sealed vault protocol', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('never accepts plaintext, enforces authorization and immutable nonce/version evidence, and atomically revokes', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			id = randomUUID(),
			other = { tenantId: randomUUID(), actorId: 'owner' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		let unavailable = false,
			allowed = true;
		const authority: ZkVaultAuthority = {
			authorize: async (principal, vaultId) => {
				if (unavailable) throw new Error('R08 unavailable');
				return (
					allowed &&
					principal.tenantId === tenantId &&
					principal.actorId === 'owner' &&
					vaultId === id
				);
			},
		};
		const service = new ZkE2eeVaultService(db, coordinator, authority);
		const secret = 'CLIENT_ONLY_SECRET_秘密',
			key = randomBytes(32),
			rotatedKey = randomBytes(32);
		function aad(keyVersion: number, version: number) {
			return Buffer.from(JSON.stringify(['nrj8n-vault-v1', tenantId, id, keyVersion, version]));
		}
		function seal(k: Buffer, keyVersion: number, version: number, nonce = randomBytes(12)) {
			const cipher = createCipheriv('aes-256-gcm', k, nonce);
			cipher.setAAD(aad(keyVersion, version));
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
		}
		const initial = { vaultId: id, ...seal(key, 1, 1) };
		await expect(
			service.create(p, 'plain', { ...initial, plaintextSecret: secret }),
		).rejects.toThrow();
		await expect(
			service.create(p, 'raw-key', { ...initial, encryptionKeyHex: key.toString('hex') }),
		).rejects.toThrow();
		await expect(service.create(other, 'other', initial)).rejects.toMatchObject({
			code: 'VAULT_ACCESS_DENIED',
		});
		const created = await service.create(p, 'create', initial);
		expect(created.result).toMatchObject({
			vaultId: id,
			version: 1,
			keyVersion: 1,
			status: 'sealed',
		});
		expect(JSON.stringify(created)).not.toContain(initial.ciphertextHex);
		expect((await service.create(p, 'create', initial)).deduplicated).toBe(true);
		await expect(
			service.create(p, 'create', { ...initial, ...seal(key, 1, 1) }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		await expect(service.getById(other, id)).rejects.toMatchObject({ code: 'VAULT_ACCESS_DENIED' });
		allowed = false;
		await expect(service.getById(p, id)).rejects.toMatchObject({ code: 'VAULT_ACCESS_DENIED' });
		allowed = true;
		unavailable = true;
		await expect(service.getById(p, id)).rejects.toMatchObject({
			code: 'VAULT_AUTHORITY_UNAVAILABLE',
		});
		unavailable = false;
		const read = await service.getById(p, id);
		expect(read.ciphertextHex).toBe(initial.ciphertextHex);
		const ciphertext = Buffer.from(read.ciphertextHex ?? '', 'hex');
		const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(read.nonceHex ?? '', 'hex'));
		decipher.setAAD(aad(1, 1));
		decipher.setAuthTag(ciphertext.subarray(-16));
		expect(
			Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]).toString(
				'utf8',
			),
		).toBe(secret);
		await expect(
			service.update(p, id, 'reuse', {
				version: 1,
				...seal(key, 1, 2, Buffer.from(initial.nonceHex, 'hex')),
			}),
		).rejects.toMatchObject({ code: 'VAULT_NONCE_REUSE' });
		const candidates = await Promise.allSettled(
			Array.from(
				{ length: 12 },
				async (_, i) =>
					await service.update(p, id, 'race-' + i, { version: 1, ...seal(key, 1, 2) }),
			),
		);
		expect(candidates.filter((c) => c.status === 'fulfilled')).toHaveLength(1);
		expect(await service.getById(p, id)).toMatchObject({ version: 2, keyVersion: 1 });
		await expect(
			service.update(p, id, 'jump', { version: 2, ...seal(rotatedKey, 3, 3) }),
		).rejects.toMatchObject({ code: 'VAULT_VERSION_CONFLICT' });
		await service.update(p, id, 'rotate', { version: 2, ...seal(rotatedKey, 2, 3) });
		await expect(service.remove(p, id, 'stale', { version: 2 })).rejects.toMatchObject({
			code: 'VAULT_VERSION_CONFLICT',
		});
		expect((await service.remove(p, id, 'revoke', { version: 3 })).result).toMatchObject({
			version: 4,
			status: 'revoked',
		});
		expect((await service.remove(p, id, 'revoke', { version: 3 })).deduplicated).toBe(true);
		await expect(service.getById(p, id)).rejects.toMatchObject({ code: 'VAULT_NOT_FOUND' });
		await expect(service.create(p, 'resurrect', initial)).rejects.toMatchObject({
			code: 'VAULT_EXISTS',
		});
		const table = '"' + (prefix + 'nrj8n_sealed_vault_f18').replace(/"/g, '""') + '"';
		const row = (
			await db.query(`SELECT * FROM ${table} WHERE tenant_id=$1 AND vault_id=$2`, [tenantId, id])
		).rows[0];
		expect(row).toMatchObject({ status: 'revoked', nonce_hex: null, ciphertext_hex: null });
		const outbox = await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30);
		expect(outbox).toHaveLength(4);
		expect(outbox.every((e) => e.topic === ZK_VAULT_EVENT_TYPE)).toBe(true);
		expect(JSON.stringify(outbox)).not.toContain(secret);
		expect(JSON.stringify(outbox)).not.toContain(initial.ciphertextHex);
		const results = '"' + (prefix + 'nrj8n_idempotency_results').replace(/"/g, '""') + '"';
		const evidence = await db.query(`SELECT * FROM ${results} WHERE tenant_id=$1`, [tenantId]);
		expect(JSON.stringify(evidence)).not.toContain(secret);
		expect(JSON.stringify(evidence)).not.toContain(initial.ciphertextHex);
		expect(JSON.stringify(evidence)).not.toContain(key.toString('hex'));
		await expect(
			db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND vault_id=$2`, [tenantId, id]),
		).rejects.toThrow('Vault tombstone is immutable');
	}, 90_000);
});
