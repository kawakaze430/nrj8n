import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nMcpRevocationProof1796655486812 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_mcp_registry_revocations_f12'),
			contracts = escape.tableName('nrj8n_mcp_tool_contracts_f12'),
			guard = escape.functionName('nrj8n_f12_revocation_guard');
		await runQuery(`CREATE TABLE ${table}(
			tenant_id TEXT NOT NULL,contract_id CHAR(64) NOT NULL,contract_digest CHAR(64) NOT NULL CHECK(contract_digest~'^[a-f0-9]{64}$'),
			receipt_id TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,contract_id),FOREIGN KEY(tenant_id,contract_id) REFERENCES ${contracts}(tenant_id,id)
		)`);
		await runQuery(
			`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'MCP registry revocation evidence immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f12_revocation_immutable')} BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f12_contract_page')} ON ${contracts}(tenant_id,created_at DESC,id DESC)`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_mcp_registry_revocations_f12');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('MCP revocation rollback blocked: preserve evidence.');
		await runQuery(`DROP INDEX ${escape.indexName('nrj8n_f12_contract_page')}`);
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f12_revocation_guard')}()`);
	}
}
