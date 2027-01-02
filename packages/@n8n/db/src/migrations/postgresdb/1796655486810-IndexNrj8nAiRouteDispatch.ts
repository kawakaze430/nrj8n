import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class IndexNrj8nAiRouteDispatch1796655486810 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_ai_routing_traces_f10');
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f10_creator_page')} ON ${table}(tenant_id,(payload_json->>'requestedBy'),updated_at DESC,id DESC)`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f10_pending_dispatch')} ON ${table}(tenant_id,updated_at,id) WHERE status='queued'`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		await runQuery(`DROP INDEX ${escape.indexName('nrj8n_f10_pending_dispatch')}`);
		await runQuery(`DROP INDEX ${escape.indexName('nrj8n_f10_creator_page')}`);
	}
}
