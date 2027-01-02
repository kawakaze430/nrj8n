import type { MigrationContext, ReversibleMigration } from '../migration-types';

/** Verified immutable generated artifacts, separate from the export manifest. */
export class CreateNrj8nPdfExportArtifacts1796655486824 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_pdf_artifacts_f24');
		await runQuery(`CREATE TABLE ${table} (
			tenant_id VARCHAR(128) NOT NULL, job_id UUID NOT NULL,
			pdf_bytes BYTEA NOT NULL, byte_length INTEGER NOT NULL CHECK (byte_length BETWEEN 16 AND 16777216),
			artifact_sha256 CHAR(64) NOT NULL CHECK (artifact_sha256 ~ '^[a-f0-9]{64}$'),
			evidence_json JSONB NOT NULL CHECK (jsonb_typeof(evidence_json)='object'),
			evidence_sha256 CHAR(64) NOT NULL CHECK (evidence_sha256 ~ '^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			PRIMARY KEY (tenant_id, job_id), CHECK (octet_length(pdf_bytes)=byte_length)
		)`);
		const breaker = escape.tableName('nrj8n_pdf_render_breaker_f24');
		await runQuery(`CREATE TABLE ${breaker} (
			tenant_id VARCHAR(128) PRIMARY KEY, failures INTEGER NOT NULL DEFAULT 0 CHECK(failures BETWEEN 0 AND 100),
			open_until TIMESTAMPTZ, lease_id UUID, lease_until TIMESTAMPTZ,
			CHECK ((lease_id IS NULL)=(lease_until IS NULL))
		)`);
		const guard = escape.functionName('nrj8n_f24_artifact_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'Verified PDF artifact evidence is immutable'; END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f24_artifact_immutable')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_pdf_artifacts_f24');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('PDF artifact rollback blocked: preserve evidence.');
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_pdf_render_breaker_f24')}`);
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f24_artifact_guard')}()`);
	}
}
