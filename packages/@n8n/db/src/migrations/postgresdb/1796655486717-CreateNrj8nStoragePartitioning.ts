import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nStoragePartitioning1796655486717 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const catalogs = escape.tableName('nrj8n_storage_partition_catalog_f17'),
			months = escape.tableName('nrj8n_f17_months'),
			identities = escape.tableName('nrj8n_f17_identity'),
			items = escape.tableName('nrj8n_f17_rows'),
			backups = escape.tableName('nrj8n_f17_backups');
		await runQuery(`CREATE TABLE ${catalogs}(
			tenant_id TEXT NOT NULL,id UUID NOT NULL,workspace_id TEXT NOT NULL,dataset_ref TEXT NOT NULL,backup_profile_ref TEXT NOT NULL,target_digest CHAR(64) NOT NULL CHECK(target_digest~'^[a-f0-9]{64}$'),
			retention_days INTEGER NOT NULL CHECK(retention_days BETWEEN 7 AND 3650),version INTEGER NOT NULL CHECK(version>0),
			PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,workspace_id,dataset_ref)
		)`);
		await runQuery(
			`CREATE TABLE ${months}(month DATE PRIMARY KEY CHECK(extract(day FROM month)=1 AND month>='2000-01-01' AND month<'2100-01-01'))`,
		);
		await runQuery(`CREATE TABLE ${identities}(
			tenant_id TEXT NOT NULL,dataset_id UUID NOT NULL,id UUID NOT NULL,shard SMALLINT NOT NULL,month DATE NOT NULL REFERENCES ${months}(month),
			occurred_at TIMESTAMPTZ NOT NULL,key_ref TEXT NOT NULL,content_digest CHAR(64) NOT NULL CHECK(content_digest~'^[a-f0-9]{64}$'),
			PRIMARY KEY(tenant_id,dataset_id,id),UNIQUE(tenant_id,dataset_id,id,shard,month,occurred_at,key_ref,content_digest),
			FOREIGN KEY(tenant_id,dataset_id) REFERENCES ${catalogs}(tenant_id,id),
			CHECK(shard=get_byte(sha256(convert_to(tenant_id,'UTF8')),3)%16),
			CHECK(month=date_trunc('month',occurred_at AT TIME ZONE 'UTC')::date AND occurred_at=date_trunc('milliseconds',occurred_at))
		)`);
		await runQuery(`CREATE TABLE ${items}(
			tenant_id TEXT NOT NULL,dataset_id UUID NOT NULL,id UUID NOT NULL,shard SMALLINT NOT NULL,month DATE NOT NULL,occurred_at TIMESTAMPTZ NOT NULL,
			key_ref TEXT NOT NULL,content_digest CHAR(64) NOT NULL,ciphertext BYTEA NOT NULL,
			PRIMARY KEY(shard,month,tenant_id,dataset_id,id),
			FOREIGN KEY(tenant_id,dataset_id,id,shard,month,occurred_at,key_ref,content_digest) REFERENCES ${identities}(tenant_id,dataset_id,id,shard,month,occurred_at,key_ref,content_digest),
			CHECK(shard=get_byte(sha256(convert_to(tenant_id,'UTF8')),3)%16),
			CHECK(month=date_trunc('month',occurred_at AT TIME ZONE 'UTC')::date AND occurred_at=date_trunc('milliseconds',occurred_at)),
			CHECK(octet_length(ciphertext) BETWEEN 1 AND 65536 AND content_digest=encode(sha256(ciphertext),'hex'))
		) PARTITION BY LIST(shard)`);
		for (let i = 0; i < 16; i++) {
			const child = escape.tableName('nrj8n_f17_h' + String(i).padStart(2, '0'));
			await runQuery(
				`CREATE TABLE ${child} PARTITION OF ${items} FOR VALUES IN (${i}) PARTITION BY RANGE(month)`,
			);
		}
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f17_range_idx')} ON ${items}(shard,month,tenant_id,dataset_id,occurred_at,id)`,
		);
		await runQuery(`CREATE TABLE ${backups}(
			tenant_id TEXT NOT NULL,id UUID NOT NULL,dataset_id UUID NOT NULL,month DATE NOT NULL REFERENCES ${months}(month),since_at TIMESTAMPTZ NOT NULL,before_at TIMESTAMPTZ NOT NULL,
			manifest BYTEA NOT NULL,manifest_digest CHAR(64) NOT NULL, row_count INTEGER NOT NULL CHECK(row_count BETWEEN 0 AND 128),
			object_key TEXT NOT NULL UNIQUE,state TEXT NOT NULL CHECK(state IN('local_verified','remote_verified')),verified_at TIMESTAMPTZ,
			PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,dataset_id) REFERENCES ${catalogs}(tenant_id,id),
			CHECK(since_at<before_at AND since_at>=(month::timestamp AT TIME ZONE 'UTC') AND before_at<=((month+interval '1 month') AT TIME ZONE 'UTC')),
			CHECK(octet_length(manifest) BETWEEN 1 AND 12582912 AND manifest_digest=encode(sha256(manifest),'hex')),
			CHECK((state='remote_verified')=(verified_at IS NOT NULL))
		)`);
		const immutable = escape.functionName('nrj8n_f17_immutable'),
			catalogGuard = escape.functionName('nrj8n_f17_catalog_guard'),
			backupGuard = escape.functionName('nrj8n_f17_backup_guard');
		await runQuery(
			`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Storage evidence is immutable'; END; $$`,
		);
		for (const [name, t] of [
			['rows', items],
			['identities', identities],
			['months', months],
		])
			await runQuery(
				`CREATE TRIGGER ${escape.triggerName('nrj8n_f17_' + name + '_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
			);
		await runQuery(`CREATE FUNCTION ${catalogGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Dataset retention evidence is immutable'; END IF;
			IF NEW.version<>OLD.version+1 OR ROW(NEW.tenant_id,NEW.id,NEW.workspace_id,NEW.dataset_ref,NEW.backup_profile_ref,NEW.target_digest) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.workspace_id,OLD.dataset_ref,OLD.backup_profile_ref,OLD.target_digest) THEN RAISE EXCEPTION 'Invalid storage policy revision'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f17_catalog_revision')} BEFORE UPDATE OR DELETE ON ${catalogs} FOR EACH ROW EXECUTE FUNCTION ${catalogGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${backupGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.state<>'local_verified' OR NEW.state<>'remote_verified' OR NEW.verified_at IS NULL OR ROW(NEW.tenant_id,NEW.id,NEW.dataset_id,NEW.month,NEW.since_at,NEW.before_at,NEW.manifest,NEW.manifest_digest,NEW.row_count,NEW.object_key) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.dataset_id,OLD.month,OLD.since_at,OLD.before_at,OLD.manifest,OLD.manifest_digest,OLD.row_count,OLD.object_key) THEN RAISE EXCEPTION 'Backup manifest evidence is immutable'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f17_backup_verify_once')} BEFORE UPDATE OR DELETE ON ${backups} FOR EACH ROW EXECUTE FUNCTION ${backupGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const catalogs = escape.tableName('nrj8n_storage_partition_catalog_f17'),
			months = escape.tableName('nrj8n_f17_months'),
			identities = escape.tableName('nrj8n_f17_identity'),
			items = escape.tableName('nrj8n_f17_rows'),
			backups = escape.tableName('nrj8n_f17_backups');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${catalogs}) OR EXISTS(SELECT 1 FROM ${items}) OR EXISTS(SELECT 1 FROM ${identities}) OR EXISTS(SELECT 1 FROM ${backups}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error(
				'Storage rollback blocked: preserve dataset, ciphertext and backup evidence.',
			);
		for (const t of [backups, items, identities, months, catalogs])
			await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f17_backup_guard', 'nrj8n_f17_catalog_guard', 'nrj8n_f17_immutable'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
