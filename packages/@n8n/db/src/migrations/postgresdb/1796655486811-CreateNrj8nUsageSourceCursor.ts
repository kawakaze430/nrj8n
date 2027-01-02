import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nUsageSourceCursor1796655486811 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		await runQuery(`CREATE TABLE ${escape.tableName('nrj8n_usage_source_cursors_f11')}(
			tenant_id TEXT NOT NULL,source TEXT NOT NULL CHECK(source IN('execution-engine','r38-ai','connector','storage')),
			cursor TEXT CHECK(cursor IS NULL OR octet_length(cursor) BETWEEN 1 AND 1024),
			version BIGINT NOT NULL DEFAULT 0 CHECK(version>=0),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,source)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f11_usage_page')} ON ${escape.tableName('nrj8n_telemetry_metering_f11')}(tenant_id,created_at DESC,id DESC)`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		await runQuery(`DROP INDEX ${escape.indexName('nrj8n_f11_usage_page')}`);
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_usage_source_cursors_f11')}`);
	}
}
