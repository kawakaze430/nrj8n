import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nWebWorkspaceSessions1796655486738 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_web_workspace_sessions_f38');
		await runQuery(
			`CREATE TABLE ${table}(tenant_id TEXT NOT NULL,user_id TEXT NOT NULL,version INTEGER NOT NULL CHECK(version>0),prefs_jsonb JSONB NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,user_id),CHECK((prefs_jsonb->>'activeRoute' IN('/workflows','/executions','/credentials','/ai-agents','/admin/queues') AND jsonb_typeof(prefs_jsonb->'completedSteps')='array' AND jsonb_array_length(prefs_jsonb->'completedSteps')<=4) IS TRUE))`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_web_workspace_sessions_f38'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Preserve workspace preferences before rollback.');
		await runQuery(`DROP TABLE ${table}`);
	}
}
