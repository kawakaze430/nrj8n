import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class IndexNrj8nSearchEvidencePage1796655486814 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f14_index_page')} ON ${escape.tableName('nrj8n_hybrid_search_index_f14')}(tenant_id,index_name,created_at DESC,id DESC)`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		await runQuery(`DROP INDEX ${escape.indexName('nrj8n_f14_index_page')}`);
	}
}
