import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class IndexNrj8nCiEvidenceDigest1796655486815 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_ci_evidence_f15');
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f15_digest')} ON ${table}(tenant_id,evidence_digest)`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f15_repo_page')} ON ${table}(tenant_id,repository_ref,attempt DESC,id)`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		await runQuery(`DROP INDEX ${escape.indexName('nrj8n_f15_repo_page')}`);
		await runQuery(`DROP INDEX ${escape.indexName('nrj8n_f15_digest')}`);
	}
}
