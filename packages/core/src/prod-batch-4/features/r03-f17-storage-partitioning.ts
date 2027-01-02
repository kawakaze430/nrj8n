import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	F17_SHARDS,
	F17_MAX_BACKUP_ROWS,
	computeTenantShard,
	partitionMonth,
	recordMonth,
	decodeStorageCiphertext,
	storageDigest,
	encodeStorageManifest,
	verifyStorageManifest,
	type BackupRecord,
} from './r03-f17-storage-protocol';
export { computeTenantShard } from './r03-f17-storage-protocol';
export const STORAGE_PARTITION_EVENT_TYPE =
	'com.kestrel.r03.postgres_object_store_partitioning_backup.v1' as const;
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z
		.string()
		.uuid()
		.refine((v) => v === v.toLowerCase()),
	Month = z.string().regex(/^20[0-9]{2}-(0[1-9]|1[0-2])-01$/),
	Utc = z
		.string()
		.datetime()
		.refine((v) => {
			try {
				return new Date(v).toISOString() === v;
			} catch {
				return false;
			}
		});
export const CreateStoragePartitionSchema = z
	.object({
		workspaceId: Ref,
		datasetRef: Ref,
		backupProfileRef: Ref,
		retentionDays: z.number().int().min(7).max(3650).default(90),
	})
	.strict();
export const UpdateStoragePartitionSchema = z
	.object({
		version: z.number().int().positive(),
		retentionDays: z.number().int().min(7).max(3650),
	})
	.strict();
export const AppendStorageRecordSchema = z
	.object({ id: Id, occurredAt: Utc, keyRef: Ref, ciphertext: z.string().max(87382) })
	.strict();
export const StartStorageBackupSchema = z
	.object({ month: Month, since: Utc, before: Utc })
	.strict();
export type CreateStoragePartitionInput = z.input<typeof CreateStoragePartitionSchema>;
export type UpdateStoragePartitionInput = z.input<typeof UpdateStoragePartitionSchema>;
type P = { tenantId: string; actorId: string };
type Catalog = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	dataset_ref: string;
	backup_profile_ref: string;
	target_digest: string;
	retention_days: number;
	version: number;
};
type Item = Record<string, unknown> & {
	id: string;
	occurred_at: Date | string;
	key_ref: string;
	ciphertext: Buffer;
	content_digest: string;
};
type Backup = Record<string, unknown> & {
	id: string;
	dataset_id: string;
	month: string;
	since_at: Date | string;
	before_at: Date | string;
	manifest: Buffer;
	manifest_digest: string;
	row_count: number;
	object_key: string;
	state: 'local_verified' | 'remote_verified';
};
export interface StorageBackupTarget {
	tenantId: string;
	workspaceId: string;
	profileRef: string;
	storeRef: string;
}
export interface StoragePartitionAuthority {
	authorize(
		p: P,
		workspaceId: string,
		datasetRef: string,
		action: 'create' | 'read' | 'write' | 'policy' | 'backup' | 'restore',
	): Promise<boolean>;
	authorizeWorker(p: P): Promise<boolean>;
	authorizeKey(p: P, datasetRef: string, keyRef: string): Promise<boolean>;
	resolveTarget(
		p: P,
		workspaceId: string,
		profileRef: string,
		datasetRef?: string,
	): Promise<StorageBackupTarget | null>;
	readObject(
		p: P,
		target: StorageBackupTarget,
		objectKey: string,
	): Promise<{ state: 'missing' } | { state: 'unavailable' } | { state: 'found'; bytes: Buffer }>;
	putIfAbsent(
		p: P,
		target: StorageBackupTarget,
		objectKey: string,
		bytes: Buffer,
		digest: string,
	): Promise<void>;
}
const Target = z
	.object({ tenantId: Ref, workspaceId: Ref, profileRef: Ref, storeRef: Ref })
	.strict();
export class StoragePartitionError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'StoragePartitionError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new StoragePartitionError(status, code, message);
const table = (db: SqlQueryExecutor, name: string) => qualifyNrj8nTable(db, name);
const catalogs = (db: SqlQueryExecutor) => table(db, 'nrj8n_storage_partition_catalog_f17'),
	items = (db: SqlQueryExecutor) => table(db, 'nrj8n_f17_rows'),
	identities = (db: SqlQueryExecutor) => table(db, 'nrj8n_f17_identity'),
	months = (db: SqlQueryExecutor) => table(db, 'nrj8n_f17_months'),
	backups = (db: SqlQueryExecutor) => table(db, 'nrj8n_f17_backups');
const topic = 'nrj8n.f17.backup';
const digestJson = (v: unknown) => storageDigest(Buffer.from(canonicalNrj8nJson(v), 'utf8'));
const iso = (v: Date | string) => new Date(v).toISOString();
async function catalog(db: SqlQueryExecutor, p: P, id: string) {
	const r = (
		await db.query<Catalog>(`SELECT * FROM ${catalogs(db)} WHERE tenant_id=$1 AND id=$2`, [
			p.tenantId,
			id,
		])
	).rows[0];
	if (!r) throw fail('STORAGE_NOT_FOUND', 'Dataset unavailable.', 404);
	return r;
}
async function backup(db: SqlQueryExecutor, p: P, id: string) {
	const r = (
		await db.query<Backup>(
			`SELECT *,month::text AS month FROM ${backups(db)} WHERE tenant_id=$1 AND id=$2`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!r) throw fail('STORAGE_NOT_FOUND', 'Backup unavailable.', 404);
	return r;
}
function scope(p: P, r: Backup) {
	return {
		tenantId: p.tenantId,
		datasetId: r.dataset_id,
		month: r.month,
		since: iso(r.since_at),
		before: iso(r.before_at),
	};
}
function validatePrincipal(p: P) {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
}
export class StoragePartitionService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: StoragePartitionAuthority,
	) {}
	private async allow(
		p: P,
		w: string,
		r: string,
		a: 'create' | 'read' | 'write' | 'policy' | 'backup' | 'restore',
	) {
		validatePrincipal(p);
		if (!Object.is(await this.authority.authorize(p, w, r, a), true))
			throw fail('STORAGE_ACCESS_DENIED', 'Dataset permission denied.', 403);
	}
	private async target(p: P, w: string, ref: string, datasetRef: string) {
		const raw = await this.authority.resolveTarget(p, w, ref, datasetRef);
		if (!raw) throw fail('STORAGE_TARGET_DENIED', 'Backup target unavailable.', 403);
		const result = Target.parse(raw);
		if (result.tenantId !== p.tenantId || result.workspaceId !== w || result.profileRef !== ref)
			throw fail('STORAGE_TARGET_SCOPE', 'Backup target scope mismatch.', 403);
		return result;
	}
	async provisionMonth(p: P, raw: string) {
		validatePrincipal(p);
		if (!Object.is(await this.authority.authorizeWorker(p), true))
			throw fail('STORAGE_WORKER_DENIED', 'Partition provisioning denied.', 403);
		const m = partitionMonth(Month.parse(raw));
		return await this.coordinator.execute(
			{ ...p, operation: 'f17.provisionMonth', idempotencyKey: m.start, request: m.start },
			async (db) => {
				if (!(await this.authority.authorizeWorker(p)))
					throw fail('STORAGE_WORKER_DENIED', 'Partition provisioning denied.', 403);
				await db.query('SELECT pg_advisory_xact_lock(171717,101)');
				const existing = await db.query(`SELECT month FROM ${months(db)} WHERE month=$1::date`, [
					m.start,
				]);
				if (existing.rows.length === 0) {
					for (let shard = 0; shard < F17_SHARDS; shard++) {
						const tag = String(shard).padStart(2, '0'),
							parent = table(db, 'nrj8n_f17_h' + tag),
							child = table(db, 'nrj8n_f17_h' + tag + '_m' + m.label);
						await db.query(
							`CREATE TABLE ${child} PARTITION OF ${parent} FOR VALUES FROM ('${m.start}') TO ('${m.end}')`,
						);
					}
					await db.query(`INSERT INTO ${months(db)}(month) VALUES($1::date)`, [m.start]);
				}
				return { month: m.start, shards: F17_SHARDS };
			},
		);
	}
	async create(p: P, key: string, raw: unknown) {
		const started = Date.now();
		const i = CreateStoragePartitionSchema.parse(raw);
		await this.allow(p, i.workspaceId, i.datasetRef, 'create');
		const target = await this.target(p, i.workspaceId, i.backupProfileRef, i.datasetRef),
			targetDigest = digestJson(target);
		return await this.coordinator.execute(
			{ ...p, operation: 'f17.create', idempotencyKey: key, request: { ...i, targetDigest } },
			async (db) => {
				await this.allow(p, i.workspaceId, i.datasetRef, 'create');
				if (
					digestJson(await this.target(p, i.workspaceId, i.backupProfileRef, i.datasetRef)) !==
					targetDigest
				)
					throw fail('STORAGE_TARGET_CHANGED', 'Backup profile changed.');
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${catalogs(db)}(tenant_id,id,workspace_id,dataset_ref,backup_profile_ref,target_digest,retention_days,version) VALUES($1,$2,$3,$4,$5,$6,$7,1)`,
					[
						p.tenantId,
						id,
						i.workspaceId,
						i.datasetRef,
						i.backupProfileRef,
						targetDigest,
						i.retentionDays,
					],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F17',
					entityId: id,
					action: 'create',
					latencyMs: Math.max(0, Date.now() - started),
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f17-created:' + id,
					topic: STORAGE_PARTITION_EVENT_TYPE,
					payload: { action: 'create', datasetId: id, version: 1 },
				});
				return {
					id,
					version: 1,
					shard: computeTenantShard(p.tenantId),
					retentionDays: i.retentionDays,
				};
			},
		);
	}
	async update(p: P, id: string, key: string, raw: unknown) {
		const started = Date.now();
		Id.parse(id);
		const i = UpdateStoragePartitionSchema.parse(raw),
			r = await catalog(this.db, p, id);
		await this.allow(p, r.workspace_id, r.dataset_ref, 'policy');
		return await this.coordinator.execute(
			{ ...p, operation: 'f17.policy', idempotencyKey: key, request: { id, ...i } },
			async (db) => {
				await this.allow(p, r.workspace_id, r.dataset_ref, 'policy');
				const result = await db.query(
					`UPDATE ${catalogs(db)} SET retention_days=$3,version=version+1 WHERE tenant_id=$1 AND id=$2 AND version=$4 RETURNING version`,
					[p.tenantId, id, i.retentionDays, i.version],
				);
				if (result.rowCount !== 1)
					throw fail('STORAGE_VERSION_CONFLICT', 'Dataset policy changed.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F17',
					entityId: id,
					action: 'policy',
					latencyMs: Math.max(0, Date.now() - started),
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f17-policy:' + id + ':' + (i.version + 1),
					topic: STORAGE_PARTITION_EVENT_TYPE,
					payload: {
						action: 'policy',
						datasetId: id,
						version: i.version + 1,
						retentionDays: i.retentionDays,
					},
				});
				return { id, version: i.version + 1, retentionDays: i.retentionDays };
			},
		);
	}
	async append(p: P, datasetId: string, key: string, raw: unknown) {
		const started = Date.now();
		Id.parse(datasetId);
		const i = AppendStorageRecordSchema.parse(raw),
			r = await catalog(this.db, p, datasetId);
		await this.allow(p, r.workspace_id, r.dataset_ref, 'write');
		if (!Object.is(await this.authority.authorizeKey(p, r.dataset_ref, i.keyRef), true))
			throw fail('STORAGE_KEY_DENIED', 'Encryption key reference unavailable.', 403);
		const bytes = decodeStorageCiphertext(i.ciphertext),
			digest = storageDigest(bytes),
			month = recordMonth(i.occurredAt),
			shard = computeTenantShard(p.tenantId);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f17.append',
				idempotencyKey: key,
				request: { datasetId, id: i.id, occurredAt: i.occurredAt, keyRef: i.keyRef, digest },
			},
			async (db) => {
				await this.allow(p, r.workspace_id, r.dataset_ref, 'write');
				if (!(await this.authority.authorizeKey(p, r.dataset_ref, i.keyRef)))
					throw fail('STORAGE_KEY_DENIED', 'Encryption key reference unavailable.', 403);
				if (
					!(await db.query(`SELECT month FROM ${months(db)} WHERE month=$1::date`, [month])).rows
						.length
				)
					throw fail(
						'STORAGE_PARTITION_UNAVAILABLE',
						'Provision the UTC month before writing.',
						503,
					);
				const result = await db.query(
					`INSERT INTO ${identities(db)}(tenant_id,dataset_id,id,shard,month,occurred_at,key_ref,content_digest) VALUES($1,$2,$3,$4,$5::date,$6::timestamptz,$7,$8) ON CONFLICT DO NOTHING RETURNING id`,
					[p.tenantId, datasetId, i.id, shard, month, i.occurredAt, i.keyRef, digest],
				);
				if (result.rowCount !== 1) {
					const existing = (
						await db.query<{ occurred_at: Date | string; key_ref: string; content_digest: string }>(
							`SELECT occurred_at,key_ref,content_digest FROM ${identities(db)} WHERE tenant_id=$1 AND dataset_id=$2 AND id=$3`,
							[p.tenantId, datasetId, i.id],
						)
					).rows[0];
					if (
						!existing ||
						iso(existing.occurred_at) !== i.occurredAt ||
						existing.key_ref !== i.keyRef ||
						existing.content_digest !== digest
					)
						throw fail('STORAGE_RECORD_CONFLICT', 'Immutable record identity changed.');
					return { id: i.id, month, shard, digest, duplicate: true };
				}
				await db.query(
					`INSERT INTO ${items(db)}(tenant_id,dataset_id,id,shard,month,occurred_at,key_ref,content_digest,ciphertext) VALUES($1,$2,$3,$4,$5::date,$6::timestamptz,$7,$8,$9)`,
					[p.tenantId, datasetId, i.id, shard, month, i.occurredAt, i.keyRef, digest, bytes],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F17',
					entityId: i.id,
					action: 'append',
					latencyMs: Math.max(0, Date.now() - started),
				});
				return { id: i.id, month, shard, digest, duplicate: false };
			},
		);
	}
	async getById(p: P, datasetId: string, month: string, id: string) {
		Id.parse(datasetId);
		Id.parse(id);
		Month.parse(month);
		const r = await catalog(this.db, p, datasetId);
		await this.allow(p, r.workspace_id, r.dataset_ref, 'read');
		const item = (
			await this.db.query<Item>(
				`SELECT id,occurred_at,key_ref,content_digest,ciphertext FROM ${items(this.db)} WHERE shard=$1 AND month=$2::date AND tenant_id=$3 AND dataset_id=$4 AND id=$5`,
				[computeTenantShard(p.tenantId), month, p.tenantId, datasetId, id],
			)
		).rows[0];
		if (!item) throw fail('STORAGE_NOT_FOUND', 'Record unavailable.', 404);
		if (!Buffer.isBuffer(item.ciphertext) || storageDigest(item.ciphertext) !== item.content_digest)
			throw fail('STORAGE_CORRUPT', 'Record integrity mismatch.', 503);
		await this.allow(p, r.workspace_id, r.dataset_ref, 'read');
		if (!(await this.authority.authorizeKey(p, r.dataset_ref, item.key_ref)))
			throw fail('STORAGE_KEY_DENIED', 'Encryption key reference unavailable.', 403);
		return {
			id: item.id,
			occurredAt: iso(item.occurred_at),
			keyRef: item.key_ref,
			ciphertext: item.ciphertext.toString('base64url'),
			digest: item.content_digest,
		};
	}
	async createBackup(p: P, datasetId: string, key: string, raw: unknown) {
		const started = Date.now();
		Id.parse(datasetId);
		const i = StartStorageBackupSchema.parse(raw),
			r = await catalog(this.db, p, datasetId);
		await this.allow(p, r.workspace_id, r.dataset_ref, 'backup');
		const bounds = partitionMonth(i.month);
		if (
			i.since >= i.before ||
			i.since < bounds.start + 'T00:00:00.000Z' ||
			i.before > bounds.end + 'T00:00:00.000Z'
		)
			throw fail('STORAGE_BACKUP_RANGE', 'Backup must be within one UTC month.', 400);
		return await this.coordinator.execute(
			{ ...p, operation: 'f17.backup', idempotencyKey: key, request: { datasetId, ...i } },
			async (db) => {
				await this.allow(p, r.workspace_id, r.dataset_ref, 'backup');
				if (
					!(await db.query(`SELECT month FROM ${months(db)} WHERE month=$1::date`, [i.month])).rows
						.length
				)
					throw fail('STORAGE_PARTITION_UNAVAILABLE', 'Month unavailable.', 503);
				const rows = (
					await db.query<Item>(
						`SELECT id,occurred_at,key_ref,content_digest,ciphertext FROM ${items(db)} WHERE shard=$1 AND month=$2::date AND tenant_id=$3 AND dataset_id=$4 AND occurred_at>=$5::timestamptz AND occurred_at<$6::timestamptz ORDER BY occurred_at,id LIMIT $7`,
						[
							computeTenantShard(p.tenantId),
							i.month,
							p.tenantId,
							datasetId,
							i.since,
							i.before,
							F17_MAX_BACKUP_ROWS + 1,
						],
					)
				).rows;
				if (rows.length > F17_MAX_BACKUP_ROWS)
					throw fail('STORAGE_BACKUP_TOO_LARGE', 'Split the time range before retrying.', 400);
				const records: BackupRecord[] = rows.map((x) => ({
					id: x.id,
					occurredAt: iso(x.occurred_at),
					keyRef: x.key_ref,
					ciphertext: x.ciphertext.toString('base64url'),
					digest: x.content_digest,
				}));
				for (const keyRef of new Set(records.map((x) => x.keyRef)))
					if (!(await this.authority.authorizeKey(p, r.dataset_ref, keyRef)))
						throw fail('STORAGE_KEY_DENIED', 'Encryption key reference unavailable.', 403);
				const rawManifest = encodeStorageManifest({
						version: 1,
						tenantId: p.tenantId,
						datasetId,
						...i,
						records,
					}),
					digest = storageDigest(rawManifest),
					id = randomUUID(),
					objectKey = 'nrj8n-f17/' + digestJson(p.tenantId) + '/' + datasetId + '/' + id;
				await db.query(
					`INSERT INTO ${backups(db)}(tenant_id,id,dataset_id,month,since_at,before_at,manifest,manifest_digest,row_count,object_key,state) VALUES($1,$2,$3,$4::date,$5::timestamptz,$6::timestamptz,$7,$8,$9,$10,'local_verified')`,
					[
						p.tenantId,
						id,
						datasetId,
						i.month,
						i.since,
						i.before,
						rawManifest,
						digest,
						records.length,
						objectKey,
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: id,
					topic,
					payload: { id },
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F17',
					entityId: id,
					action: 'backup',
					latencyMs: Math.max(0, Date.now() - started),
				});
				return { id, digest, rowCount: records.length, state: 'local_verified' };
			},
		);
	}
	async dispatchBackup(p: P) {
		validatePrincipal(p);
		if (!Object.is(await this.authority.authorizeWorker(p), true))
			throw fail('STORAGE_WORKER_DENIED', 'Backup worker access denied.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 120, topic);
		if (!claim) return null;
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await backup(this.db, p, id),
				c = await catalog(this.db, p, r.dataset_id);
			await this.allow(p, c.workspace_id, c.dataset_ref, 'backup');
			if (r.state === 'remote_verified') {
				await box.complete(p.tenantId, claim.id, claim.leaseId);
				return { id, state: r.state };
			}
			const verifiedManifest = verifyStorageManifest(r.manifest, r.manifest_digest, scope(p, r));
			if (verifiedManifest.records.length !== r.row_count)
				throw fail('STORAGE_BACKUP_CORRUPT', 'Stored backup count mismatch.', 503);
			for (const ref of new Set(verifiedManifest.records.map((row) => row.keyRef)))
				if (!(await this.authority.authorizeKey(p, c.dataset_ref, ref)))
					throw fail('STORAGE_KEY_DENIED', 'Encryption key reference unavailable.', 403);
			const target = await this.target(p, c.workspace_id, c.backup_profile_ref, c.dataset_ref);
			if (digestJson(target) !== c.target_digest)
				throw fail('STORAGE_TARGET_CHANGED', 'Backup profile changed; local copy retained.');
			let remote = await this.authority.readObject(p, target, r.object_key);
			if (remote.state === 'unavailable')
				throw fail('STORAGE_REMOTE_UNKNOWN', 'Store state unavailable; no blind upload.', 503);
			if (remote.state === 'missing') {
				await this.authority.putIfAbsent(
					p,
					target,
					r.object_key,
					Buffer.from(r.manifest),
					r.manifest_digest,
				);
				remote = await this.authority.readObject(p, target, r.object_key);
			}
			if (
				remote.state !== 'found' ||
				!Buffer.isBuffer(remote.bytes) ||
				!remote.bytes.equals(r.manifest)
			)
				throw fail('STORAGE_REMOTE_INTEGRITY', 'Remote copy not verified.', 503);
			verifyStorageManifest(remote.bytes, r.manifest_digest, scope(p, r));
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f17.remoteVerified',
					idempotencyKey: digestJson([claim.id, claim.leaseId]),
					request: { id, digest: r.manifest_digest },
				},
				async (db) => {
					if (!(await this.authority.authorizeWorker(p)))
						throw fail('STORAGE_WORKER_DENIED', 'Backup worker access denied.', 403);
					await this.allow(p, c.workspace_id, c.dataset_ref, 'backup');
					for (const ref of new Set(verifiedManifest.records.map((row) => row.keyRef)))
						if (!(await this.authority.authorizeKey(p, c.dataset_ref, ref)))
							throw fail('STORAGE_KEY_DENIED', 'Encryption key reference unavailable.', 403);
					if (
						digestJson(
							await this.target(p, c.workspace_id, c.backup_profile_ref, c.dataset_ref),
						) !== c.target_digest
					)
						throw fail('STORAGE_TARGET_CHANGED', 'Backup profile changed.');
					if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
						throw fail('STORAGE_LEASE_LOST', 'Backup lease lost.');
					await db.query(
						`UPDATE ${backups(db)} SET state='remote_verified',verified_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND state='local_verified'`,
						[p.tenantId, id],
					);
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: 'f17-verified:' + id,
						topic: STORAGE_PARTITION_EVENT_TYPE,
						payload: {
							id,
							datasetId: r.dataset_id,
							digest: r.manifest_digest,
							rowCount: r.row_count,
						},
					});
					return { id, state: 'remote_verified' };
				},
			);
		} catch (e) {
			await box.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw e;
		}
	}
	async readBackup(p: P, id: string) {
		Id.parse(id);
		const r = await backup(this.db, p, id),
			c = await catalog(this.db, p, r.dataset_id);
		await this.allow(p, c.workspace_id, c.dataset_ref, 'restore');
		const manifest = verifyStorageManifest(r.manifest, r.manifest_digest, scope(p, r));
		if (manifest.records.length !== r.row_count)
			throw fail('STORAGE_BACKUP_CORRUPT', 'Stored backup count mismatch.', 503);
		for (const ref of new Set(manifest.records.map((x) => x.keyRef)))
			if (!(await this.authority.authorizeKey(p, c.dataset_ref, ref)))
				throw fail('STORAGE_KEY_DENIED', 'Encryption key reference unavailable.', 403);
		await this.allow(p, c.workspace_id, c.dataset_ref, 'restore');
		return { id, state: r.state, digest: r.manifest_digest, rowCount: r.row_count, manifest };
	}
	async getCatalog(p: P, id: string) {
		Id.parse(id);
		const r = await catalog(this.db, p, id);
		await this.allow(p, r.workspace_id, r.dataset_ref, 'read');
		return {
			id: r.id,
			workspaceId: r.workspace_id,
			datasetRef: r.dataset_ref,
			backupProfileRef: r.backup_profile_ref,
			retentionDays: r.retention_days,
			version: r.version,
			shard: computeTenantShard(p.tenantId),
		};
	}
	async listCatalogs(p: P, workspaceId: string, limit = 50, offset = 0) {
		validatePrincipal(p);
		Ref.parse(workspaceId);
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw fail('STORAGE_PAGE_INVALID', 'Invalid catalog page.', 400);
		const rows = (
			await this.db.query<Catalog>(
				`SELECT * FROM ${catalogs(this.db)} WHERE tenant_id=$1 AND workspace_id=$2 ORDER BY id LIMIT $3 OFFSET $4`,
				[p.tenantId, workspaceId, limit, offset],
			)
		).rows;
		const result = [];
		for (const r of rows)
			if (await this.authority.authorize(p, r.workspace_id, r.dataset_ref, 'read'))
				result.push({
					id: r.id,
					workspaceId: r.workspace_id,
					datasetRef: r.dataset_ref,
					backupProfileRef: r.backup_profile_ref,
					retentionDays: r.retention_days,
					version: r.version,
					shard: computeTenantShard(p.tenantId),
				});
		return result;
	}
	async backupStatus(p: P, id: string) {
		Id.parse(id);
		const r = await backup(this.db, p, id),
			c = await catalog(this.db, p, r.dataset_id);
		await this.allow(p, c.workspace_id, c.dataset_ref, 'read');
		return {
			id,
			datasetId: r.dataset_id,
			state: r.state,
			digest: r.manifest_digest,
			rowCount: r.row_count,
			month: r.month,
			since: iso(r.since_at),
			before: iso(r.before_at),
		};
	}
	async listBackups(p: P, datasetId: string, limit = 50, offset = 0) {
		Id.parse(datasetId);
		const c = await catalog(this.db, p, datasetId);
		await this.allow(p, c.workspace_id, c.dataset_ref, 'read');
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Number.isSafeInteger(offset) ||
			offset < 0 ||
			offset > 1000000
		)
			throw fail('STORAGE_PAGE_INVALID', 'Invalid backup page.', 400);
		const rows = (
			await this.db.query<Backup>(
				`SELECT id,dataset_id,month::text AS month,since_at,before_at,manifest_digest,row_count,state FROM ${backups(this.db)} WHERE tenant_id=$1 AND dataset_id=$2 ORDER BY before_at DESC,id LIMIT $3 OFFSET $4`,
				[p.tenantId, datasetId, limit, offset],
			)
		).rows;
		await this.allow(p, c.workspace_id, c.dataset_ref, 'read');
		return rows.map((r) => ({
			id: r.id,
			datasetId: r.dataset_id,
			state: r.state,
			digest: r.manifest_digest,
			rowCount: r.row_count,
			month: r.month,
			since: iso(r.since_at),
			before: iso(r.before_at),
		}));
	}
	/** Restore exact verified ciphertext only to its original tenant/dataset. Existing
	 * matching rows are preserved; conflicting immutable identities abort the whole transaction. */
	async restoreBackup(p: P, id: string, key: string, raw: unknown) {
		const started = Date.now();
		Id.parse(id);
		const input = z
			.object({
				schemaVersion: z.literal(1),
				source: z.enum(['local', 'remote']),
				expectedDigest: z.string().regex(/^[a-f0-9]{64}$/),
			})
			.strict()
			.parse(raw);
		const r = await backup(this.db, p, id),
			c = await catalog(this.db, p, r.dataset_id);
		await this.allow(p, c.workspace_id, c.dataset_ref, 'restore');
		if (r.manifest_digest !== input.expectedDigest)
			throw fail('STORAGE_BACKUP_CONFLICT', 'Backup digest changed.');
		let bytes = r.manifest;
		if (input.source === 'remote') {
			if (r.state !== 'remote_verified')
				throw fail('STORAGE_REMOTE_UNVERIFIED', 'Remote backup not verified.');
			const target = await this.target(p, c.workspace_id, c.backup_profile_ref, c.dataset_ref);
			if (digestJson(target) !== c.target_digest)
				throw fail('STORAGE_TARGET_CHANGED', 'Backup profile changed.');
			const remote = await this.authority.readObject(p, target, r.object_key);
			if (remote.state !== 'found' || !remote.bytes.equals(r.manifest))
				throw fail('STORAGE_REMOTE_INTEGRITY', 'Exact remote backup unavailable.', 503);
			bytes = remote.bytes;
		}
		const manifest = verifyStorageManifest(bytes, r.manifest_digest, scope(p, r));
		if (manifest.records.length !== r.row_count)
			throw fail('STORAGE_BACKUP_CORRUPT', 'Stored backup count mismatch.', 503);
		return await this.coordinator.execute(
			{ ...p, operation: 'f17.restore', idempotencyKey: key, request: { id, ...input } },
			async (db) => {
				await this.allow(p, c.workspace_id, c.dataset_ref, 'restore');
				for (const ref of new Set(manifest.records.map((row) => row.keyRef)))
					if (!(await this.authority.authorizeKey(p, c.dataset_ref, ref)))
						throw fail('STORAGE_KEY_DENIED', 'Encryption key reference unavailable.', 403);
				const shard = computeTenantShard(p.tenantId);
				let inserted = 0;
				for (const item of manifest.records) {
					const args = [
						p.tenantId,
						r.dataset_id,
						item.id,
						shard,
						r.month,
						item.occurredAt,
						item.keyRef,
						item.digest,
					];
					await db.query(
						`INSERT INTO ${identities(db)}(tenant_id,dataset_id,id,shard,month,occurred_at,key_ref,content_digest) VALUES($1,$2,$3,$4,$5::date,$6::timestamptz,$7,$8) ON CONFLICT DO NOTHING`,
						args,
					);
					const row = (
						await db.query<Item>(
							`SELECT id,occurred_at,key_ref,content_digest,ciphertext FROM ${items(db)} WHERE shard=$1 AND month=$2::date AND tenant_id=$3 AND dataset_id=$4 AND id=$5`,
							[shard, r.month, p.tenantId, r.dataset_id, item.id],
						)
					).rows[0];
					const ciphertext = decodeStorageCiphertext(item.ciphertext);
					if (row) {
						if (
							iso(row.occurred_at) !== item.occurredAt ||
							row.key_ref !== item.keyRef ||
							row.content_digest !== item.digest ||
							!row.ciphertext.equals(ciphertext)
						)
							throw fail('STORAGE_RECORD_CONFLICT', 'Immutable restore record conflict.');
						continue;
					}
					// Composite FK rejects an existing identity with different metadata.
					const written = await db.query(
						`INSERT INTO ${items(db)}(tenant_id,dataset_id,id,shard,month,occurred_at,key_ref,content_digest,ciphertext) VALUES($1,$2,$3,$4,$5::date,$6::timestamptz,$7,$8,$9) ON CONFLICT DO NOTHING RETURNING id`,
						[...args, ciphertext],
					);
					if (written.rowCount !== 1)
						throw fail('STORAGE_RESTORE_RACE', 'Concurrent restore; retry using same key.');
					inserted++;
				}
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F17',
					entityId: id,
					action: 'restore',
					latencyMs: Math.max(0, Date.now() - started),
				});
				const receipt = {
					id,
					datasetId: r.dataset_id,
					digest: r.manifest_digest,
					source: input.source,
					restored: inserted,
					existing: manifest.records.length - inserted,
				};
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f17-restored:' + digestJson([p.actorId, key]),
					topic: STORAGE_PARTITION_EVENT_TYPE,
					payload: { action: 'restore', ...receipt },
				});
				return receipt;
			},
		);
	}
}
