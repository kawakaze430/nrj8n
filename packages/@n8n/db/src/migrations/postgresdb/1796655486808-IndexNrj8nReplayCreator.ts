import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class IndexNrj8nReplayCreator1796655486808 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f08_creator_recent')} ON ${escape.tableName('nrj8n_core_f08_state_f08')}(tenant_id,(payload_json->>'createdBy'),updated_at DESC,id DESC)`,
		);
	}

	async down({ escape, runQuery }: MigrationContext) {
		await runQuery(`DROP INDEX ${escape.indexName('nrj8n_f08_creator_recent')}`);
	}
}
