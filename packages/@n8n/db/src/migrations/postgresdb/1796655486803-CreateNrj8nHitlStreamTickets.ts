import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nHitlStreamTickets1796655486803 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_f03_stream_tickets');
		await runQuery(`CREATE TABLE ${table}(
			token_digest CHAR(64) PRIMARY KEY CHECK(token_digest ~ '^[a-f0-9]{64}$'),
			session_digest CHAR(64) NOT NULL CHECK(session_digest ~ '^[a-f0-9]{64}$'),
			tenant_id TEXT NOT NULL, actor_id TEXT NOT NULL, workflow_id TEXT NOT NULL,
			approval_id TEXT NOT NULL, origin TEXT NOT NULL,
			after_version INTEGER NOT NULL CHECK(after_version BETWEEN 0 AND 2147483647),
			expires_at TIMESTAMPTZ NOT NULL
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f03_stream_ticket_expiry')}
			ON ${table}(expires_at)`);
		const notify = escape.functionName('nrj8n_f03_approval_notify');
		await runQuery(`CREATE FUNCTION ${notify}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				PERFORM pg_notify('nrj8n_hitl_updates', json_build_array(TG_TABLE_NAME, NEW.tenant_id, NEW.id)::text);
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f03_approval_notify')}
			AFTER INSERT OR UPDATE ON ${escape.tableName('nrj8n_core_f03_state_f03')}
			FOR EACH ROW EXECUTE FUNCTION ${notify}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		await runQuery(`DROP TRIGGER ${escape.triggerName('nrj8n_f03_approval_notify')}
			ON ${escape.tableName('nrj8n_core_f03_state_f03')}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f03_approval_notify')}()`);
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_f03_stream_tickets')}`);
	}
}
