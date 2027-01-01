import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nSchedulerEvidence1796655486767 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const s = escape.tableName('nrj8n_deterministic_scheduler_f67'),
			f = escape.tableName('nrj8n_schedule_fires_f67');
		await runQuery(`CREATE TABLE ${s}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,
			config_json JSONB NOT NULL CHECK(jsonb_typeof(config_json)='object'),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			status TEXT NOT NULL CHECK(status IN('active','paused','archived')),cursor_ms BIGINT NOT NULL CHECK(cursor_ms>0),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),UNIQUE(tenant_id,id,workflow_id))`);
		await runQuery(`CREATE TABLE ${f}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,schedule_id CHAR(64) NOT NULL,workflow_id TEXT NOT NULL,
			local_key TEXT NOT NULL CHECK(local_key~'^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}$'),scheduled_ms BIGINT NOT NULL CHECK(scheduled_ms>0),receipt_id TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),FOREIGN KEY(tenant_id,schedule_id,workflow_id) REFERENCES ${s}(tenant_id,id,workflow_id),
			UNIQUE(tenant_id,schedule_id,local_key))`);
		const sg = escape.functionName('nrj8n_f67_schedule_guard'),
			fg = escape.functionName('nrj8n_f67_fire_guard');
		await runQuery(`CREATE FUNCTION ${sg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Schedule history is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workflow_id,NEW.created_at,NEW.config_json-'catchupPolicy') IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.workflow_id,OLD.created_at,OLD.config_json-'catchupPolicy') OR OLD.status='archived' OR NEW.cursor_ms<OLD.cursor_ms
				THEN RAISE EXCEPTION 'Invalid scheduler history mutation'; END IF;
			IF NEW.version=OLD.version THEN
				IF OLD.status<>'active' OR NEW.status<>OLD.status OR NEW.config_json IS DISTINCT FROM OLD.config_json THEN RAISE EXCEPTION 'Invalid scheduler cursor transition'; END IF;
			ELSIF NEW.version<>OLD.version+1 OR NEW.cursor_ms<>OLD.cursor_ms THEN RAISE EXCEPTION 'Invalid schedule configuration revision'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f67_schedule_immutable')} BEFORE UPDATE OR DELETE ON ${s} FOR EACH ROW EXECUTE FUNCTION ${sg}()`,
		);
		await runQuery(`CREATE FUNCTION ${fg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Fire identity is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.schedule_id,NEW.workflow_id,NEW.local_key,NEW.scheduled_ms,NEW.created_at) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.schedule_id,OLD.workflow_id,OLD.local_key,OLD.scheduled_ms,OLD.created_at) OR OLD.receipt_id IS NOT NULL OR NEW.receipt_id IS NULL
				THEN RAISE EXCEPTION 'Invalid fire receipt transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f67_fire_immutable')} BEFORE UPDATE OR DELETE ON ${f} FOR EACH ROW EXECUTE FUNCTION ${fg}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const s = escape.tableName('nrj8n_deterministic_scheduler_f67'),
			f = escape.tableName('nrj8n_schedule_fires_f67');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${s}) OR EXISTS(SELECT 1 FROM ${f}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Scheduler rollback blocked: preserve fire evidence.');
		await runQuery(`DROP TABLE ${f}`);
		await runQuery(`DROP TABLE ${s}`);
		for (const name of ['nrj8n_f67_fire_guard', 'nrj8n_f67_schedule_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(name)}()`);
	}
}
