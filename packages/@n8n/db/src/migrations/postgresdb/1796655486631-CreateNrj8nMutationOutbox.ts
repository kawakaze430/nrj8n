import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nMutationOutbox1796655486631 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		await runQuery(`CREATE TABLE ${escape.tableName('nrj8n_idempotency_results')} (
			tenant_id TEXT NOT NULL,
			actor_id TEXT NOT NULL,
			operation TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			request_checksum CHAR(64) NOT NULL,
			result_json JSONB NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			completed_at TIMESTAMPTZ NULL,
			PRIMARY KEY (tenant_id, actor_id, operation, idempotency_key),
			CHECK ((completed_at IS NULL AND result_json IS NULL) OR
				(completed_at IS NOT NULL AND result_json IS NOT NULL))
		)`);
		const outbox = escape.tableName('nrj8n_mutation_outbox');
		await runQuery(`CREATE TABLE ${outbox} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			event_key TEXT NOT NULL,
			topic TEXT NOT NULL,
			payload_json JSONB NOT NULL,
			payload_checksum CHAR(64) NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			delivered_at TIMESTAMPTZ NULL,
			lease_id TEXT NULL,
			lease_until TIMESTAMPTZ NULL,
			attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
			UNIQUE (tenant_id, event_key),
			CHECK ((lease_id IS NULL) = (lease_until IS NULL))
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_outbox_ready_idx')}
			ON ${outbox} (tenant_id, available_at, created_at) WHERE delivered_at IS NULL`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const tables = ['nrj8n_idempotency_results', 'nrj8n_mutation_outbox'];
		for (const table of tables) {
			const rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${escape.tableName(table)}) AS has_data`,
			);
			const hasData: unknown = rows[0]?.has_data;
			if (typeof hasData !== 'boolean' || hasData) {
				throw new Error(
					'NRJ8N transaction rollback blocked: preserve replay and delivery records first.',
				);
			}
		}
		for (const table of tables) await runQuery(`DROP TABLE ${escape.tableName(table)}`);
	}
}
