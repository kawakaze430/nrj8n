import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	CredentialVaultService,
	NativeOAuthRefreshBroker,
	Nrj8nMutationCoordinator,
	type VaultAuthorizer,
	type VaultKeyProvider,
} from 'n8n-core';
import { randomBytes, randomUUID } from 'node:crypto';

describe('F07 encrypted credential lifecycle and tenant isolation', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('stores only authenticated envelopes, deduplicates changes, rotates KEK and permanently revokes', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' };
		const authorize: VaultAuthorizer = async (p, provider, _id, action) =>
			p.tenantId === tenantId &&
			provider === 'oauth' &&
			(p.actorId === 'owner' ? action !== 'use' : p.actorId === 'worker' && action === 'use');
		const firstKey = { id: 'key-v1', key: randomBytes(32) },
			secondKey = { id: 'key-v2', key: randomBytes(32) };
		let activeKey = firstKey,
			available = true;
		const keys: VaultKeyProvider = {
			activeKey: async (tenant) => {
				if (tenant !== tenantId || !available) throw new Error('key provider unavailable');
				return activeKey;
			},
			resolveKey: async (tenant, id) =>
				tenant === tenantId && available
					? id === firstKey.id
						? firstKey
						: id === secondKey.id
							? secondKey
							: null
					: null,
		};
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const queryRunner = source.createQueryRunner();
					try {
						return await queryRunner.query(sql, params, useStructuredResult);
					} finally {
						await queryRunner.release();
					}
				},
			},
			prefix,
		);
		{
			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
			const service = new CredentialVaultService(db, coordinator, authorize, keys, randomBytes(32));
			const input = {
				credentialName: 'test OAuth',
				provider: 'oauth',
				secretValue: 'private-credential-fixture-1',
				oauthScopes: ['read'],
			};
			await expect(
				service.create({ ...owner, actorId: 'intruder' }, 'bad', input),
			).rejects.toMatchObject({ code: 'VAULT_ACCESS_DENIED' });
			const created = await Promise.all(
				Array.from({ length: 3 }, async () => await service.create(owner, 'create', input)),
			);
			expect(created.filter((r) => !r.deduplicated)).toHaveLength(1);
			const id = created[0].result.id;
			expect(new Set(created.map((r) => r.result.id)).size).toBe(1);
			expect(JSON.stringify(created)).not.toContain(input.secretValue);
			expect(JSON.stringify(created)).not.toContain('envelope');
			await expect(
				service.create(owner, 'create', { ...input, secretValue: 'changed-fixture' }),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			expect(await service.getById({ tenantId: randomUUID(), actorId: 'owner' }, id)).toBeNull();
			expect(await service.list({ ...owner, actorId: 'intruder' })).toEqual([]);
			await expect(service.resolveSecretForWorker(owner, id)).rejects.toMatchObject({
				code: 'VAULT_ACCESS_DENIED',
			});
			const table = '"' + (prefix + 'nrj8n_core_f07_state_f07').replace(/"/g, '""') + '"';
			const idem = '"' + (prefix + 'nrj8n_idempotency_results').replace(/"/g, '""') + '"';
			const stored = await db.query(
				`SELECT payload_json FROM ${table} WHERE tenant_id=$1 AND id=$2`,
				[tenantId, id],
			);
			const encoded = JSON.stringify(stored.rows);
			expect(encoded).toContain('key-v1');
			expect(encoded).not.toContain(input.secretValue);
			expect(encoded).not.toContain('secretFingerprintSha256');
			expect(
				JSON.stringify(
					(await db.query(`SELECT * FROM ${idem} WHERE tenant_id=$1`, [tenantId])).rows,
				),
			).not.toContain(input.secretValue);
			const opened = await service.resolveSecretForWorker(worker, id);
			expect(opened.toString()).toBe(input.secretValue);
			opened.fill(0);
			available = false;
			await expect(service.resolveSecretForWorker(worker, id)).rejects.toMatchObject({
				code: 'VAULT_KEY_UNAVAILABLE',
			});
			available = true;
			activeKey = secondKey;
			const rotation = {
				action: 'rotate',
				version: 1,
				newSecretValue: 'private-credential-fixture-2',
				expiresInSeconds: 3600,
			};
			const rotated = await service.update(owner, id, 'rotate', rotation);
			expect(rotated?.result).toMatchObject({ revision: 2, version: 2, status: 'active' });
			expect(JSON.stringify(rotated)).not.toContain(rotation.newSecretValue);
			expect((await service.update(owner, id, 'rotate', rotation))?.deduplicated).toBe(true);
			await expect(service.update(owner, id, 'stale', rotation)).rejects.toMatchObject({
				code: 'VERSION_CONFLICT',
			});
			expect(
				JSON.stringify(
					(
						await db.query(`SELECT payload_json FROM ${table} WHERE tenant_id=$1 AND id=$2`, [
							tenantId,
							id,
						])
					).rows,
				),
			).toContain('key-v2');
			const next = await service.resolveSecretForWorker(worker, id);
			expect(next.toString()).toBe(rotation.newSecretValue);
			next.fill(0);
			expect(
				(await service.update(owner, id, 'revoke', { action: 'revoke', version: 2 }))?.result
					.status,
			).toBe('revoked');
			expect(
				(await service.update(owner, id, 'revoke', { action: 'revoke', version: 2 }))?.deduplicated,
			).toBe(true);
			expect(
				(
					await db.query(
						`SELECT payload_json->'envelope' AS envelope FROM ${table} WHERE tenant_id=$1 AND id=$2`,
						[tenantId, id],
					)
				).rows[0]?.envelope,
			).toBeNull();
			await expect(service.resolveSecretForWorker(worker, id)).rejects.toMatchObject({
				code: 'VAULT_UNAVAILABLE',
			});
			await expect(
				service.update(owner, id, 'resurrect', { ...rotation, version: 3 }),
			).rejects.toMatchObject({ code: 'VAULT_REVOKED' });
			const victim = await service.create(owner, 'tamper-fixture', input);
			await db.query(
				`UPDATE ${table} SET version=version+1,payload_json=jsonb_set(payload_json,'{revision}','2'::jsonb) WHERE tenant_id=$1 AND id=$2`,
				[tenantId, victim.result.id],
			);
			await expect(service.getById(owner, victim.result.id)).rejects.toMatchObject({
				code: 'VAULT_STATE_INVALID',
			});
			await expect(service.resolveSecretForWorker(worker, victim.result.id)).rejects.toMatchObject({
				code: 'VAULT_STATE_INVALID',
			});

			await expect(
				db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND id=$2`, [tenantId, id]),
			).rejects.toThrow('Credential revocation history cannot be deleted');
		}
	});

	it('deduplicates, isolates credential targets and freezes unknown external outcomes', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			expect(
				() =>
					new Nrj8nMutationCoordinator({
						databaseType: source.options.type,
						createRunner: () => source.createQueryRunner(),
					}),
			).toThrow('require PostgreSQL');
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const p = { tenantId: randomUUID(), actorId: 'owner' };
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
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		let permitted = true;
		let attempts = 0;
		const broker = new NativeOAuthRefreshBroker(
			db,
			coordinator,
			async (actor) => permitted && actor.tenantId === p.tenantId && actor.actorId === p.actorId,
			async () => {
				attempts++;
				throw new Error('reply lost after token server accepted refresh');
			},
		);
		const credentialId = 'native-oauth-' + randomUUID();
		const job = await broker.enqueue(p, credentialId, 'job');
		expect((await broker.enqueue(p, credentialId, 'job')).deduplicated).toBe(true);
		await expect(broker.enqueue(p, 'another', 'job')).rejects.toMatchObject({
			code: 'IDEMPOTENCY_PAYLOAD_CONFLICT',
		});
		await expect(
			broker.get({ ...p, tenantId: randomUUID() }, credentialId, job.result.id),
		).rejects.toMatchObject({ code: 'OAUTH_ACCESS_DENIED' });
		await Promise.all(
			Array.from({ length: 8 }, async () => await broker.dispatch(p, credentialId, job.result.id)),
		);
		expect(attempts).toBe(1);
		expect(await broker.get(p, credentialId, job.result.id)).toMatchObject({
			status: 'unknown',
			version: 3,
		});
		await expect(broker.enqueue(p, credentialId, 'second')).rejects.toMatchObject({
			code: 'OAUTH_TARGET_BUSY',
		});
		await broker.dispatch(p, credentialId, job.result.id);
		expect(attempts).toBe(1);
		const newCredential = 'different-' + randomUUID();
		const next = await broker.enqueue(p, newCredential, 'new');
		permitted = false;
		expect(await broker.dispatch(p, newCredential, next.result.id)).toMatchObject({
			status: 'denied',
			version: 2,
		});
		expect(attempts).toBe(1);
		permitted = true;
		const table = '"' + (prefix + 'nrj8n_f07_oauth_jobs').replace(/"/g, '""') + '"';
		await expect(db.query(`DELETE FROM ${table} WHERE id=$1`, [job.result.id])).rejects.toThrow(
			'OAuth job evidence cannot be deleted',
		);
		const tampered = await broker.enqueue(p, 'tampered-' + randomUUID(), 'tamper');
		await db.query(`UPDATE ${table} SET status='denied',version=version+1 WHERE id=$1`, [
			tampered.result.id,
		]);
		await expect(
			broker.get(p, tampered.result.credentialId, tampered.result.id),
		).rejects.toMatchObject({ code: 'OAUTH_JOB_INTEGRITY' });
	});
});
