import type { MigrationContext, ReversibleMigration } from '../migration-types';

/** Operational tenant/bucket counters, shared across PostgreSQL-backed replicas. */
export class CreateNrj8nRateLimitBuckets1796655486630 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		await runQuery(`CREATE TABLE ${escape.tableName('nrj8n_rate_limit_buckets')} (
			tenant_id TEXT NOT NULL,
			bucket_key TEXT NOT NULL,
			tokens DOUBLE PRECISION NOT NULL CHECK (tokens >= 0 AND tokens < 'Infinity'::double precision),
			last_refill_ms BIGINT NOT NULL,
			allowed BOOLEAN NOT NULL,
			retry_after_seconds INTEGER NOT NULL CHECK (retry_after_seconds >= 0),
			PRIMARY KEY (tenant_id, bucket_key)
		)`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		// These are ephemeral admission counters, not usage or billing records.
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_rate_limit_buckets')}`);
	}
}
