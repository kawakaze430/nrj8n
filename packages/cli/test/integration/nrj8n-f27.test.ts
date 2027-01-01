import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	SsoScimAuditService,
	type SsoScimAuthority,
	type VerifiedNativeScimSnapshot,
	type ScimSyncReceipt,
	signScimSyncReceipt,
	verifyAuditChainIntegrity,
} from 'n8n-core';
import { generateKeyPairSync, randomUUID } from 'node:crypto';

describe('F27 real PostgreSQL directory-managed tuple synchronization and immutable audit', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('uses verified native SSO/SCIM snapshots, durably replaces only connection-managed grants and recovers lost acknowledgement', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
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
		const fixture = '"f27_provider_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(tenant_id TEXT NOT NULL,connection_id TEXT NOT NULL,version INTEGER NOT NULL,managed JSONB NOT NULL,manual_grants JSONB NOT NULL,PRIMARY KEY(tenant_id,connection_id))`,
		);
		try {
			await db.query(
				`INSERT INTO ${fixture} VALUES($1,'directory',0,'[]'::jsonb,'["manual-admin"]'::jsonb),($1,'other-directory',0,'["other-managed"]'::jsonb,'[]'::jsonb),($2,'directory',0,'["other-tenant"]'::jsonb,'[]'::jsonb)`,
				[tenantId, other.tenantId],
			);
			const keys = generateKeyPairSync('ed25519'),
				receipts = new Map<string, { receipt: ScimSyncReceipt; signature: string }>();
			let generation = 1,
				unsafe = false,
				foreign = false,
				providerUnknown = false,
				providerSafe = true,
				lostAck = true,
				actualCalls = 0;
			const authority: SsoScimAuthority = {
				authorize: async (pr, id, action) =>
					pr.tenantId === tenantId &&
					id === 'directory' &&
					(action === 'dispatch' ? pr.actorId === 'worker' : pr.actorId === 'owner'),
				authorizeWorker: async (pr) => pr.tenantId === tenantId && pr.actorId === 'worker',
				readNativeSnapshot: async (pr, id, snapshotId): Promise<VerifiedNativeScimSnapshot> => ({
					tenantId: foreign ? other.tenantId : pr.tenantId,
					connectionId: id,
					snapshotId,
					sourceVersion: generation,
					protocol: 'oidc',
					issuer: 'https://idp.example.invalid',
					redirectUri: 'https://host.example.invalid/callback',
					nativeSsoEnabled: true,
					nativeScimEnabled: true,
					groups: [
						{ groupId: 'team', memberExternalIds: ['ext-a', 'ext-b', 'unknown'] },
						{ groupId: 'readonly', memberExternalIds: ['ext-a'] },
					],
					members: [
						{ externalId: 'ext-a', userId: 'user-a', active: true },
						{ externalId: 'ext-b', userId: 'user-b', active: generation === 1 },
					],
					mappings: [
						{ groupId: 'team', role: unsafe ? ('owner' as never) : 'editor' },
						{ groupId: 'readonly', role: 'viewer' },
					],
				}),
				canReplaceManagedAtomically: async () => providerSafe,
				lookup: async (_pr, b) => {
					const receipt = receipts.get(b.operationId);
					return providerUnknown
						? { state: 'unknown' }
						: receipt
							? { state: 'found', ...receipt }
							: { state: 'absent' };
				},
				replaceManaged: async (_pr, b, tuples) => {
					actualCalls++;
					const start = performance.now();
					const saved = await db.query(
						`UPDATE ${fixture} SET version=$3,managed=$4::jsonb WHERE tenant_id=$1 AND connection_id=$2 AND version=$5 RETURNING version`,
						[
							b.tenantId,
							b.connectionId,
							b.version,
							JSON.stringify(tuples),
							b.expectedAppliedVersion,
						],
					);
					if (saved.rowCount !== 1) throw Error('Fixture managed namespace CAS failed.');
					const receipt: ScimSyncReceipt = {
						...b,
						keyId: 'r22',
						receiptId: 'receipt-' + b.version,
						actualAppliedVersion: b.version,
						atomicReplace: true,
						durationMs: performance.now() - start,
					};
					const signed = { receipt, signature: signScimSyncReceipt(receipt, keys.privateKey) };
					receipts.set(b.operationId, signed);
					if (lostAck) {
						lostAck = false;
						throw Error('Provider acknowledged but worker disconnected.');
					}
					return signed;
				},
				resolveSigner: async (_pr, id) => (id === 'r22' ? keys.publicKey : null),
			};
			const service = new SsoScimAuditService(db, coordinator, authority),
				input = { connectionId: 'directory', snapshotId: 'snapshot-1' };
			await expect(
				service.create(p, 'raw-role', { ...input, groupMappings: [{ role: 'owner' }] }),
			).rejects.toThrow();
			await expect(service.create(other, 'cross', input)).rejects.toMatchObject({
				code: 'SCIM_ACCESS_DENIED',
			});
			foreign = true;
			await expect(service.create(p, 'cross-source', input)).rejects.toMatchObject({
				code: 'SCIM_SOURCE_SCOPE',
			});
			foreign = false;
			unsafe = true;
			await expect(service.create(p, 'privileged', input)).rejects.toThrow();
			unsafe = false;
			expect((await service.create(p, 'create', input)).result).toMatchObject({
				phase: 'pending',
				version: 1,
			});
			expect((await service.create(p, 'create', input)).deduplicated).toBe(true);
			expect(await service.getById(p, 'directory')).toMatchObject({
				phase: 'pending',
				desiredTupleCount: 3,
				confirmedCurrentTupleCount: 0,
			});
			await expect(service.dispatch(p)).rejects.toMatchObject({ code: 'SCIM_WORKER_DENIED' });
			providerUnknown = true;
			await expect(service.apply(worker, 'directory', 1)).rejects.toMatchObject({
				code: 'SCIM_PROVIDER_UNKNOWN',
			});
			providerUnknown = false;
			providerSafe = false;
			await expect(service.apply(worker, 'directory', 1)).rejects.toMatchObject({
				code: 'SCIM_PROVIDER_UNSAFE',
			});
			providerSafe = true;
			expect(actualCalls).toBe(0);
			await expect(service.apply(worker, 'directory', 1)).rejects.toThrow('worker disconnected');
			expect(actualCalls).toBe(1);
			expect(await service.getById(p, 'directory')).toMatchObject({ phase: 'pending' });
			expect(await service.apply(worker, 'directory', 1)).toMatchObject({
				phase: 'active',
				appliedVersion: 1,
				confirmedCurrentTupleCount: 3,
			});
			expect(actualCalls).toBe(1);
			await service.dispatch(worker); // authoritative receipt already persisted
			generation = 2;
			const racing = await Promise.allSettled(
				Array.from(
					{ length: 12 },
					async (_, i) =>
						await service.update(p, 'directory', 'race-' + i, {
							action: 'sync',
							version: 1,
							snapshotId: 'snapshot-2',
						}),
				),
			);
			expect(racing.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
			await expect(
				service.update(p, 'directory', 'pending', { action: 'suspend', version: 2 }),
			).rejects.toMatchObject({ code: 'SCIM_VERSION_CONFLICT' });
			await service.dispatch(worker);
			expect(await service.getById(p, 'directory')).toMatchObject({
				phase: 'active',
				version: 2,
				appliedVersion: 2,
				desiredTupleCount: 2,
			});
			const row = (
				await db.query(
					`SELECT managed,manual_grants FROM ${fixture} WHERE tenant_id=$1 AND connection_id='directory'`,
					[tenantId],
				)
			).rows[0];
			expect(JSON.stringify(row)).not.toContain('user-b');
			expect(row).toMatchObject({ manual_grants: ['manual-admin'] });
			await expect(
				service.update(p, 'directory', 'stale-source', {
					action: 'sync',
					version: 2,
					snapshotId: 'snapshot-2',
				}),
			).rejects.toMatchObject({ code: 'SCIM_SOURCE_STALE' });
			await service.update(p, 'directory', 'suspend', { action: 'suspend', version: 2 });
			await service.dispatch(worker);
			expect(await service.getById(p, 'directory')).toMatchObject({
				phase: 'suspended',
				version: 3,
				appliedVersion: 3,
				confirmedCurrentTupleCount: 0,
			});
			expect(
				(
					await db.query(
						`SELECT managed,manual_grants FROM ${fixture} WHERE tenant_id=$1 AND connection_id='directory'`,
						[tenantId],
					)
				).rows[0],
			).toMatchObject({ managed: [], manual_grants: ['manual-admin'] });
			expect(
				(
					await db.query(
						`SELECT managed FROM ${fixture} WHERE tenant_id=$1 AND connection_id='other-directory'`,
						[tenantId],
					)
				).rows[0],
			).toMatchObject({ managed: ['other-managed'] });
			expect(
				(
					await db.query(
						`SELECT managed FROM ${fixture} WHERE tenant_id=$1 AND connection_id='directory'`,
						[other.tenantId],
					)
				).rows[0],
			).toMatchObject({ managed: ['other-tenant'] });
			const audit = await service.audit(p, 'directory');
			expect(audit.entries).toHaveLength(6);
			expect(verifyAuditChainIntegrity(audit.entries, tenantId, 'directory', audit.head)).toBe(
				true,
			);
			expect(
				verifyAuditChainIntegrity(
					[{ ...audit.entries[0], detailsDigest: '0'.repeat(64) }, ...audit.entries.slice(1)],
					tenantId,
					'directory',
					audit.head,
				),
			).toBe(false);
			const table = '"' + (prefix + 'nrj8n_scim_audit_f27').replace(/"/g, '""') + '"';
			await expect(db.query(`DELETE FROM ${table} WHERE tenant_id=$1`, [tenantId])).rejects.toThrow(
				'SCIM audit evidence is immutable',
			);
			const events = await new PostgresNrj8nOutbox(db).claim(tenantId, 10, 30);
			expect(events).toHaveLength(3);
			expect(JSON.stringify(events)).not.toContain('ext-a');
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	}, 90_000);
});
