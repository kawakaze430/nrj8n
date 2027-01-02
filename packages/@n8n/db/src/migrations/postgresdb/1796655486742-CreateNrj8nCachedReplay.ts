import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nCachedReplay1796655486742 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const snapshots = escape.tableName('nrj8n_cached_replay_f42'),
			frames = escape.tableName('nrj8n_cached_replay_frames_f42'),
			forks = escape.tableName('nrj8n_cached_replay_forks_f42');
		await runQuery(`CREATE TABLE ${snapshots}(
			id UUID PRIMARY KEY,tenant_id TEXT NOT NULL,execution_id TEXT NOT NULL,workflow_revision TEXT NOT NULL,
			journal_digest CHAR(64) NOT NULL CHECK(journal_digest~'^[a-f0-9]{64}$'),key_id TEXT NOT NULL,
			trace_digest CHAR(64) NOT NULL CHECK(trace_digest~'^[a-f0-9]{64}$'),frame_count INTEGER NOT NULL CHECK(frame_count BETWEEN 1 AND 100),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),UNIQUE(tenant_id,id)
		)`);
		await runQuery(`CREATE TABLE ${frames}(
			tenant_id TEXT NOT NULL,snapshot_id UUID NOT NULL,step_index INTEGER NOT NULL CHECK(step_index BETWEEN 0 AND 99),
			envelope_json JSONB NOT NULL,frame_digest CHAR(64) NOT NULL CHECK(frame_digest~'^[a-f0-9]{64}$'),
			PRIMARY KEY(tenant_id,snapshot_id,step_index),FOREIGN KEY(tenant_id,snapshot_id) REFERENCES ${snapshots}(tenant_id,id),
			CHECK((envelope_json->>'nonceHex'~'^[a-f0-9]{24}$' AND envelope_json->>'tagHex'~'^[a-f0-9]{32}$'
				AND envelope_json->>'ciphertextHex'~'^([a-f0-9]{2})+$' AND length(envelope_json->>'ciphertextHex')<=131072) IS TRUE)
		)`);
		await runQuery(`CREATE TABLE ${forks}(
			tenant_id TEXT NOT NULL,snapshot_id UUID NOT NULL,version INTEGER NOT NULL CHECK(version>0),from_step INTEGER NOT NULL CHECK(from_step BETWEEN 0 AND 99),
			patch_json JSONB,patch_digest CHAR(64) CHECK(patch_digest~'^[a-f0-9]{64}$'),
			PRIMARY KEY(tenant_id,snapshot_id,version),FOREIGN KEY(tenant_id,snapshot_id) REFERENCES ${snapshots}(tenant_id,id),
			CHECK((patch_json IS NULL)=(patch_digest IS NULL)),
			CHECK(patch_json IS NULL OR (patch_json->>'nonceHex'~'^[a-f0-9]{24}$' AND patch_json->>'tagHex'~'^[a-f0-9]{32}$'
				AND patch_json->>'ciphertextHex'~'^([a-f0-9]{2})+$' AND length(patch_json->>'ciphertextHex')<=131072) IS TRUE)
		)`);
		const snapshotGuard = escape.functionName('nrj8n_f42_snapshot_guard'),
			immutable = escape.functionName('nrj8n_f42_immutable');
		await runQuery(`CREATE FUNCTION ${snapshotGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Replay snapshots are immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.execution_id,NEW.workflow_revision,NEW.journal_digest,NEW.key_id,NEW.trace_digest,NEW.frame_count) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.execution_id,OLD.workflow_revision,OLD.journal_digest,OLD.key_id,OLD.trace_digest,OLD.frame_count)
				OR NEW.version<>OLD.version+1 OR NOT EXISTS(SELECT 1 FROM ${forks} WHERE tenant_id=NEW.tenant_id AND snapshot_id=NEW.id AND version=NEW.version AND from_step<NEW.frame_count)
				THEN RAISE EXCEPTION 'Invalid replay fork transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f42_snapshot_transition')} BEFORE UPDATE OR DELETE ON ${snapshots} FOR EACH ROW EXECUTE FUNCTION ${snapshotGuard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Replay frame and fork history is immutable'; END; $$`,
		);
		for (const [table, name] of [
			[frames, 'frame'],
			[forks, 'fork'],
		])
			await runQuery(
				`CREATE TRIGGER ${escape.triggerName('nrj8n_f42_' + name + '_immutable')} BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
			);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const snapshots = escape.tableName('nrj8n_cached_replay_f42'),
			frames = escape.tableName('nrj8n_cached_replay_frames_f42'),
			forks = escape.tableName('nrj8n_cached_replay_forks_f42');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${snapshots}) OR EXISTS(SELECT 1 FROM ${frames}) OR EXISTS(SELECT 1 FROM ${forks}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Replay rollback blocked: preserve encrypted journal and fork evidence.');
		for (const t of [forks, frames, snapshots]) await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f42_immutable')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f42_snapshot_guard')}()`);
	}
}
