import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nRegionalDirectory1796655486736 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const dir = escape.tableName('nrj8n_regional_shard_directory_f36'),
			rev = escape.tableName('nrj8n_f36_topology'),
			health = escape.tableName('nrj8n_f36_health'),
			versions = escape.tableName('nrj8n_f36_versions'),
			frontier = escape.tableName('nrj8n_f36_frontier');
		await runQuery(
			`CREATE TABLE ${dir} (tenant_id TEXT NOT NULL,directory_id TEXT NOT NULL,workspace_id TEXT NOT NULL,epoch INTEGER NOT NULL CHECK(epoch>0),PRIMARY KEY(tenant_id,directory_id),UNIQUE(tenant_id,directory_id,workspace_id),CHECK(length(tenant_id) BETWEEN 1 AND 160),CHECK(length(directory_id) BETWEEN 1 AND 160),CHECK(length(workspace_id) BETWEEN 1 AND 160))`,
		);
		await runQuery(
			`CREATE TABLE ${rev} (tenant_id TEXT NOT NULL,directory_id TEXT NOT NULL,epoch INTEGER NOT NULL CHECK(epoch>0),profile_ref TEXT NOT NULL,digest CHAR(64) NOT NULL CHECK(digest~'^[a-f0-9]{64}$'),topology JSONB NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,directory_id,epoch),UNIQUE(tenant_id,directory_id,digest),FOREIGN KEY(tenant_id,directory_id) REFERENCES ${dir}(tenant_id,directory_id),CHECK((topology->>'tenantId'=tenant_id AND topology->>'directoryId'=directory_id AND (topology->>'epoch')::integer=epoch AND jsonb_typeof(topology->'activeRegions')='array' AND jsonb_typeof(topology->'residencyRegions')='array') IS TRUE))`,
		);
		await runQuery(
			`ALTER TABLE ${dir} ADD CONSTRAINT ${escape.columnName('nrj8n_f36_epoch_fk')} FOREIGN KEY(tenant_id,directory_id,epoch) REFERENCES ${rev}(tenant_id,directory_id,epoch) DEFERRABLE INITIALLY DEFERRED`,
		);
		await runQuery(
			`CREATE TABLE ${health} (tenant_id TEXT NOT NULL,directory_id TEXT NOT NULL,epoch INTEGER NOT NULL,edge_ref TEXT NOT NULL,region TEXT NOT NULL CHECK(region IN('us-east-1','us-west-2','eu-central-1','ap-south-1','ap-northeast-1')),observed_at_ms BIGINT NOT NULL CHECK(observed_at_ms>0),digest CHAR(64) NOT NULL CHECK(digest~'^[a-f0-9]{64}$'),observation JSONB NOT NULL,signature CHAR(128) NOT NULL CHECK(signature~'^[a-f0-9]{128}$'),PRIMARY KEY(tenant_id,directory_id,epoch,edge_ref,region,observed_at_ms),FOREIGN KEY(tenant_id,directory_id,epoch) REFERENCES ${rev}(tenant_id,directory_id,epoch),CHECK((observation->>'edgeRef'=edge_ref AND observation->>'region'=region AND (observation->>'epoch')::integer=epoch AND (observation->>'observedAtMs')::bigint=observed_at_ms AND jsonb_array_length(observation->'ttfbSamplesMs') BETWEEN 20 AND 200) IS TRUE))`,
		);
		await runQuery(
			`CREATE TABLE ${versions} (tenant_id TEXT NOT NULL,directory_id TEXT NOT NULL,epoch INTEGER NOT NULL,key_ref TEXT NOT NULL,origin TEXT NOT NULL CHECK(origin IN('us-east-1','us-west-2','eu-central-1','ap-south-1','ap-northeast-1')),sequence BIGINT NOT NULL CHECK(sequence>0),digest CHAR(64) NOT NULL CHECK(digest~'^[a-f0-9]{64}$'),event JSONB NOT NULL,signature CHAR(128) NOT NULL CHECK(signature~'^[a-f0-9]{128}$'),PRIMARY KEY(tenant_id,directory_id,epoch,key_ref,origin,sequence),UNIQUE(tenant_id,directory_id,epoch,key_ref,digest),FOREIGN KEY(tenant_id,directory_id,epoch) REFERENCES ${rev}(tenant_id,directory_id,epoch),CHECK((event->>'keyRef'=key_ref AND event->>'origin'=origin AND (event->>'epoch')::integer=epoch AND (event->>'sequence')::bigint=sequence AND jsonb_typeof(event->'clock')='object') IS TRUE))`,
		);
		await runQuery(
			`CREATE TABLE ${frontier} (tenant_id TEXT NOT NULL,directory_id TEXT NOT NULL,epoch INTEGER NOT NULL,key_ref TEXT NOT NULL,frontier JSONB NOT NULL,winner_digest CHAR(64) NOT NULL CHECK(winner_digest~'^[a-f0-9]{64}$'),PRIMARY KEY(tenant_id,directory_id,epoch,key_ref),FOREIGN KEY(tenant_id,directory_id,epoch,key_ref,winner_digest) REFERENCES ${versions}(tenant_id,directory_id,epoch,key_ref,digest),CHECK(jsonb_array_length(frontier) BETWEEN 1 AND 5))`,
		);
		const immutable = escape.functionName('nrj8n_f36_immutable'),
			epochGuard = escape.functionName('nrj8n_f36_epoch_guard');
		await runQuery(
			`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Regional signed evidence is append only'; END; $$`,
		);
		for (const [table, name] of [
			[rev, 'topology'],
			[health, 'health'],
			[versions, 'version'],
		]) {
			await runQuery(
				`CREATE TRIGGER ${escape.triggerName('nrj8n_f36_' + name + '_immutable')} BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
			);
		}
		await runQuery(`CREATE FUNCTION ${epochGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR NEW.epoch<>OLD.epoch+1 OR ROW(NEW.tenant_id,NEW.directory_id,NEW.workspace_id) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.directory_id,OLD.workspace_id) OR EXISTS(SELECT 1 FROM ${versions} WHERE tenant_id=OLD.tenant_id AND directory_id=OLD.directory_id) THEN RAISE EXCEPTION 'Regional epoch transition denied'; END IF; RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f36_epoch_transition')} BEFORE UPDATE OR DELETE ON ${dir} FOR EACH ROW EXECUTE FUNCTION ${epochGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const dir = escape.tableName('nrj8n_regional_shard_directory_f36'),
			rev = escape.tableName('nrj8n_f36_topology'),
			health = escape.tableName('nrj8n_f36_health'),
			versions = escape.tableName('nrj8n_f36_versions'),
			frontier = escape.tableName('nrj8n_f36_frontier');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${dir}) OR EXISTS(SELECT 1 FROM ${rev}) OR EXISTS(SELECT 1 FROM ${health}) OR EXISTS(SELECT 1 FROM ${versions}) OR EXISTS(SELECT 1 FROM ${frontier}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Regional rollback blocked: preserve directory and signed evidence.');
		await runQuery(`ALTER TABLE ${dir} DROP CONSTRAINT ${escape.columnName('nrj8n_f36_epoch_fk')}`);
		for (const table of [frontier, versions, health, rev, dir])
			await runQuery(`DROP TABLE ${table}`);
		for (const name of ['nrj8n_f36_immutable', 'nrj8n_f36_epoch_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(name)}()`);
	}
}
