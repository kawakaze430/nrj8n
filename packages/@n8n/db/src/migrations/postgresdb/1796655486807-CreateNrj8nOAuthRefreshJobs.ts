import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nOAuthRefreshJobs1796655486807 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_f07_oauth_jobs');
		await runQuery(`CREATE TABLE ${table} (
			id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, actor_id TEXT NOT NULL, credential_id TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','denied','unknown')),
			version INTEGER NOT NULL CHECK (version > 0),
			lease_until BIGINT, expires_at BIGINT,
			audit_checksum CHAR(64) NOT NULL CHECK (audit_checksum ~ '^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			CHECK ((status='running')=(lease_until IS NOT NULL)),
			CHECK (expires_at IS NULL OR (status='succeeded' AND expires_at>0))
		)`);
		await runQuery(`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f07_one_active_oauth')}
			ON ${table}(tenant_id,credential_id) WHERE status IN ('queued','running','unknown')`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f07_oauth_due')} ON ${table}(status,created_at,id)`);
		const guard = escape.functionName('nrj8n_f07_oauth_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'OAuth job evidence cannot be deleted'; END IF;
				IF NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.actor_id<>OLD.actor_id
					OR NEW.credential_id<>OLD.credential_id OR NEW.created_at<>OLD.created_at OR NEW.version<>OLD.version+1
					OR NOT ((OLD.status='queued' AND NEW.status IN ('running','denied'))
					OR (OLD.status='running' AND NEW.status IN ('succeeded','denied','unknown')))
				THEN RAISE EXCEPTION 'Invalid OAuth job transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f07_oauth_guard_trigger')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_f07_oauth_jobs');
		const rows = await runQuery<Array<{ has_data: boolean }>>(`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`);
		if (!Object.is(rows[0]?.has_data, false)) throw new Error('OAuth rollback blocked: preserve refresh evidence.');
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f07_oauth_guard')}()`);
	}
}
