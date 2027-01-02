import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nRebacProviderCircuit1796655486809 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		await runQuery(`CREATE TABLE ${escape.tableName('nrj8n_rebac_provider_circuit_f09')}(
			tenant_id TEXT PRIMARY KEY,
			epoch BIGINT NOT NULL DEFAULT 0 CHECK(epoch>=0),
			failures INTEGER NOT NULL DEFAULT 0 CHECK(failures BETWEEN 0 AND 5),
			failure_times BIGINT[] NOT NULL DEFAULT ARRAY[]::bigint[],
			open_until TIMESTAMPTZ,
			probe_until TIMESTAMPTZ,
			CHECK(probe_until IS NULL OR open_until IS NOT NULL),
			CHECK(cardinality(failure_times)=failures AND cardinality(failure_times)<=5)
		)`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_rebac_provider_circuit_f09')}`);
	}
}
