import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	StoragePartitionService,
	computeTenantShard,
	storageDigest,
	type StoragePartitionAuthority,
	type StorageBackupTarget,
} from 'n8n-core';
import { randomBytes, randomUUID } from 'node:crypto';
describe('F17 physical PostgreSQL partitions and verifiable backup replica', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('enforces tenant-hash/time routing, immutable encrypted rows, and exact remote backup readback with local fallback', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			outsider = { tenantId, actorId: 'outsider' },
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
		const fixture = '"f17_object_' + randomUUID().replaceAll('-', '') + '"',
			named = (t: string) => '"' + (prefix + t).replaceAll('"', '""') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(tenant_id TEXT NOT NULL,store_ref TEXT NOT NULL,object_key TEXT NOT NULL,bytes BYTEA NOT NULL,digest CHAR(64) NOT NULL,PRIMARY KEY(tenant_id,store_ref,object_key))`,
		);
		try {
			let unavailable = false,
				lostAck = true,
				corrupt = false,
				writes = 0;
			const authority: StoragePartitionAuthority = {
				authorize: async (p, w, d, a) =>
					await Promise.resolve(
						[tenantId, other.tenantId].includes(p.tenantId) &&
							w === 'workspace' &&
							d === 'dataset' &&
							(p.actorId === 'owner' || (p.actorId === 'worker' && a === 'backup')),
					),
				authorizeWorker: async (p) =>
					await Promise.resolve(p.tenantId === tenantId && p.actorId === 'worker'),
				authorizeKey: async (p, d, k) =>
					await Promise.resolve(
						[tenantId, other.tenantId].includes(p.tenantId) && d === 'dataset' && k === 'key-v1',
					),
				resolveTarget: async (p, w, ref) =>
					await Promise.resolve<StorageBackupTarget>({
						tenantId: p.tenantId,
						workspaceId: w,
						profileRef: ref,
						storeRef: 'authorized-store',
					}),
				readObject: async (p, t, key) => {
					if (unavailable) return { state: 'unavailable' };
					const r = (
						await db.query<{ bytes: Buffer }>(
							`SELECT bytes FROM ${fixture} WHERE tenant_id=$1 AND store_ref=$2 AND object_key=$3`,
							[p.tenantId, t.storeRef, key],
						)
					).rows[0];
					return r
						? { state: 'found', bytes: corrupt ? Buffer.from('bad') : r.bytes }
						: { state: 'missing' };
				},
				putIfAbsent: async (p, t, key, bytes, digest) => {
					writes++;
					expect(storageDigest(bytes)).toBe(digest);
					await db.query(
						`INSERT INTO ${fixture}(tenant_id,store_ref,object_key,bytes,digest) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
						[p.tenantId, t.storeRef, key, bytes, digest],
					);
					if (lostAck) {
						lostAck = false;
						throw Error('Remote write acknowledged but connection lost');
					}
				},
			};
			const service = new StoragePartitionService(db, coordinator, authority),
				cfg = {
					workspaceId: 'workspace',
					datasetRef: 'dataset',
					backupProfileRef: 'backup-profile',
				};
			await expect(
				service.create(owner, 'raw-table', { ...cfg, tableName: 'arbitrary' }),
			).rejects.toThrow();
			await expect(service.create(outsider, 'no-grant', cfg)).rejects.toMatchObject({
				code: 'STORAGE_ACCESS_DENIED',
			});
			await expect(service.provisionMonth(owner, '2027-01-01')).rejects.toMatchObject({
				code: 'STORAGE_WORKER_DENIED',
			});
			await expect(
				service.provisionMonth(worker, "2027-01-01'; DROP TABLE x; --"),
			).rejects.toThrow();
			const data = (await service.create(owner, 'dataset', cfg)).result,
				otherData = (await service.create(other, 'dataset', cfg)).result;
			expect(data.shard).toBe(computeTenantShard(tenantId));
			expect((await service.create(owner, 'dataset', cfg)).deduplicated).toBe(true);
			const first = {
				id: randomUUID(),
				occurredAt: '2027-01-02T03:04:05.000Z',
				keyRef: 'key-v1',
				ciphertext: randomBytes(1024).toString('base64url'),
			};
			await expect(service.append(owner, data.id, 'unprovisioned', first)).rejects.toMatchObject({
				code: 'STORAGE_PARTITION_UNAVAILABLE',
			});
			await service.provisionMonth(worker, '2027-01-01');
			await service.provisionMonth(worker, '2027-02-01');
			expect((await service.provisionMonth(worker, '2027-01-01')).deduplicated).toBe(true);
			await expect(
				service.append(owner, data.id, 'unknown-key', { ...first, keyRef: 'foreign' }),
			).rejects.toMatchObject({ code: 'STORAGE_KEY_DENIED' });
			await expect(
				service.append(owner, data.id, 'bad-encoding', { ...first, ciphertext: '%%%' }),
			).rejects.toThrow();
			const appends = await Promise.all(
				Array.from(
					{ length: 6 },
					async () => await service.append(owner, data.id, 'record', first),
				),
			);
			expect(appends.filter((x) => !x.deduplicated)).toHaveLength(1);
			expect((await service.append(owner, data.id, 'duplicate', first)).result.duplicate).toBe(
				true,
			);
			await expect(
				service.append(owner, data.id, 'conflicting', {
					...first,
					occurredAt: '2027-02-01T00:00:00.000Z',
				}),
			).rejects.toMatchObject({ code: 'STORAGE_RECORD_CONFLICT' });
			const second = { ...first, id: randomUUID(), occurredAt: '2027-02-03T00:00:00.000Z' };
			await service.append(owner, data.id, 'second', second);
			await service.append(other, otherData.id, 'other', {
				...first,
				ciphertext: randomBytes(32).toString('base64url'),
			});
			await expect(service.getById(other, data.id, '2027-01-01', first.id)).rejects.toMatchObject({
				code: 'STORAGE_NOT_FOUND',
			});
			await expect(
				service.getById(outsider, data.id, '2027-01-01', first.id),
			).rejects.toMatchObject({ code: 'STORAGE_ACCESS_DENIED' });
			expect(await service.getById(owner, data.id, '2027-01-01', first.id)).toMatchObject({
				id: first.id,
				ciphertext: first.ciphertext,
				digest: storageDigest(Buffer.from(first.ciphertext, 'base64url')),
			});
			const physical = (
				await db.query<{ physical: string }>(
					`SELECT DISTINCT tableoid::regclass::text AS physical FROM ${named('nrj8n_f17_rows')} WHERE tenant_id=$1 AND dataset_id=$2 ORDER BY physical`,
					[tenantId, data.id],
				)
			).rows;
			const tag = String(computeTenantShard(tenantId)).padStart(2, '0');
			expect(physical).toHaveLength(2);
			expect(JSON.stringify(physical)).toContain('nrj8n_f17_h' + tag + '_m202701');
			expect(JSON.stringify(physical)).toContain('nrj8n_f17_h' + tag + '_m202702');
			const plan = (
				await db.query(
					`EXPLAIN (FORMAT JSON) SELECT ciphertext FROM ${named('nrj8n_f17_rows')} WHERE shard=$1 AND month=$2::date AND tenant_id=$3 AND dataset_id=$4 AND id=$5`,
					[data.shard, '2027-01-01', tenantId, data.id, first.id],
				)
			).rows;
			expect(JSON.stringify(plan)).toContain('nrj8n_f17_h' + tag + '_m202701');
			expect(JSON.stringify(plan)).not.toContain('_m202702');
			await expect(
				db.query(
					`UPDATE ${named('nrj8n_f17_rows')} SET ciphertext=$1 WHERE tenant_id=$2 AND dataset_id=$3 AND id=$4`,
					[Buffer.from('forged'), tenantId, data.id, first.id],
				),
			).rejects.toThrow();
			expect(
				(await service.update(owner, data.id, 'policy', { version: 1, retentionDays: 60 })).result
					.version,
			).toBe(2);
			await expect(
				service.update(owner, data.id, 'stale', { version: 1, retentionDays: 30 }),
			).rejects.toMatchObject({ code: 'STORAGE_VERSION_CONFLICT' });
			const range = {
				month: '2027-01-01',
				since: '2027-01-01T00:00:00.000Z',
				before: '2027-02-01T00:00:00.000Z',
			};
			await expect(
				service.createBackup(owner, data.id, 'invalid-range', {
					...range,
					before: '2027-03-01T00:00:00.000Z',
				}),
			).rejects.toMatchObject({ code: 'STORAGE_BACKUP_RANGE' });
			const snapshot = (await service.createBackup(owner, data.id, 'snapshot', range)).result;
			expect(snapshot).toMatchObject({ state: 'local_verified', rowCount: 1 });
			const local = await service.readBackup(owner, snapshot.id);
			expect(local.manifest.records).toHaveLength(1);
			expect(local.manifest.records[0]).toMatchObject({
				id: first.id,
				ciphertext: first.ciphertext,
			});
			await expect(service.readBackup(other, snapshot.id)).rejects.toMatchObject({
				code: 'STORAGE_NOT_FOUND',
			});
			await expect(service.dispatchBackup(owner)).rejects.toMatchObject({
				code: 'STORAGE_WORKER_DENIED',
			});
			const ready = async () =>
				await db.query(
					`UPDATE ${named('nrj8n_mutation_outbox')} SET available_at=clock_timestamp() WHERE tenant_id=$1 AND topic='nrj8n.f17.backup' AND delivered_at IS NULL`,
					[tenantId],
				);
			unavailable = true;
			await expect(service.dispatchBackup(worker)).rejects.toMatchObject({
				code: 'STORAGE_REMOTE_UNKNOWN',
			});
			unavailable = false;
			expect(writes).toBe(0);
			expect((await service.readBackup(owner, snapshot.id)).state).toBe('local_verified');
			await ready();
			await expect(service.dispatchBackup(worker)).rejects.toThrow('connection lost');
			expect(writes).toBe(1);
			await ready();
			corrupt = true;
			await expect(service.dispatchBackup(worker)).rejects.toMatchObject({
				code: 'STORAGE_REMOTE_INTEGRITY',
			});
			corrupt = false;
			expect(writes).toBe(1);
			await ready();
			await service.dispatchBackup(worker);
			expect(writes).toBe(1);
			expect(await service.readBackup(owner, snapshot.id)).toMatchObject({
				state: 'remote_verified',
				digest: snapshot.digest,
				rowCount: 1,
			});
			expect(
				(
					await db.query<{ digest: string; bytes: Buffer }>(
						`SELECT digest,bytes FROM ${fixture} WHERE tenant_id=$1`,
						[tenantId],
					)
				).rows.map((r) => ({ digest: r.digest, actual: storageDigest(r.bytes) })),
			).toEqual([{ digest: snapshot.digest, actual: snapshot.digest }]);
			await expect(
				db.query(`DELETE FROM ${named('nrj8n_f17_backups')} WHERE tenant_id=$1 AND id=$2`, [
					tenantId,
					snapshot.id,
				]),
			).rejects.toThrow();
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	});
});
