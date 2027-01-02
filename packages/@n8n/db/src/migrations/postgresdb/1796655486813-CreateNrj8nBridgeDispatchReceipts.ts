import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nBridgeDispatchReceipts1796655486813 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_f13_dispatch_receipts'),
			guard = escape.functionName('nrj8n_f13_delivery_guard');
		await runQuery(`CREATE TABLE ${table}(
			tenant_id TEXT NOT NULL,outbox_id TEXT NOT NULL,rule_id UUID NOT NULL,operation_id CHAR(64) NOT NULL CHECK(operation_id~'^[a-f0-9]{64}$'),
			event_digest CHAR(64) NOT NULL CHECK(event_digest~'^[a-f0-9]{64}$'),status TEXT NOT NULL CHECK(status IN('accepted','cancelled','dead_letter','exhausted')),
			execution_id TEXT,attempts INTEGER NOT NULL CHECK(attempts>0),reason TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,outbox_id),UNIQUE(tenant_id,operation_id),CHECK((status='accepted')=(execution_id IS NOT NULL))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f13_delivery_page')} ON ${table}(tenant_id,rule_id,created_at DESC,operation_id DESC)`,
		);
		await runQuery(
			`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Bridge delivery history immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f13_delivery_immutable')} BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_f13_dispatch_receipts');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Bridge rollback blocked: retain dispatch evidence.');
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f13_delivery_guard')}()`);
	}
}
