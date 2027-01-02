import type { MigrationContext, ReversibleMigration } from '../migration-types';

/** Registered F24 thin-adapter manifest storage. */
export class CreateNrj8nPdfExportJobs1796655486724 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_document_export_jobs_f24');
		await runQuery(`CREATE TABLE ${table} (
			id UUID PRIMARY KEY,
			tenant_id VARCHAR(128) NOT NULL,
			idempotency_key VARCHAR(256) NOT NULL,
			status VARCHAR(64) NOT NULL CHECK (status IN ('queued','rendered','archived','failed')),
			payload_json JSONB NOT NULL,
			audit_checksum VARCHAR(64) NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id, idempotency_key),
			CHECK (jsonb_typeof(payload_json) = 'object' AND
				payload_json ?& ARRAY['canonicalHtml','sourceDigestSha256','requestDigestSha256',
					'artifactChecksumSha256','artifactMimeType','artifactRef','renderMode','byteLength'] AND
				jsonb_typeof(payload_json->'canonicalHtml') = 'string' AND
				jsonb_typeof(payload_json->'sourceDigestSha256') = 'string' AND
				jsonb_typeof(payload_json->'requestDigestSha256') = 'string' AND
				jsonb_typeof(payload_json->'artifactChecksumSha256') = 'string' AND
				jsonb_typeof(payload_json->'artifactMimeType') = 'string' AND
				jsonb_typeof(payload_json->'renderMode') = 'string' AND
				jsonb_typeof(payload_json->'byteLength') = 'number' AND
				(payload_json->>'sourceDigestSha256') ~ '^[a-f0-9]{64}$' AND
				(payload_json->>'requestDigestSha256') ~ '^[a-f0-9]{64}$' AND
				(payload_json->>'artifactChecksumSha256') ~ '^[a-f0-9]{64}$' AND
				(payload_json->>'byteLength')::integer > 0),
			CHECK ((payload_json->>'artifactMimeType' = 'text/html' AND
				payload_json->>'renderMode' = 'deterministic-html-fallback' AND
				payload_json->'artifactRef' = 'null'::jsonb) OR
				(payload_json->>'artifactMimeType' = 'application/pdf' AND
				payload_json->>'renderMode' = 'r01-renderer' AND
				jsonb_typeof(payload_json->'artifactRef') = 'string' AND
				length(payload_json->>'artifactRef') > 0)),
			CHECK (status <> 'rendered' OR payload_json->>'artifactMimeType' = 'application/pdf')
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f24_tenant_created')}
			ON ${table} (tenant_id, created_at DESC)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f24_tenant_status')}
			ON ${table} (tenant_id, status)`);
		const guard = escape.functionName('nrj8n_f24_export_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP = 'DELETE' THEN
					IF OLD.status NOT IN ('archived','failed') THEN
						RAISE EXCEPTION 'Active PDF export cannot be deleted';
					END IF;
					RETURN OLD;
				END IF;
				IF OLD.status = 'archived' OR NEW.id IS DISTINCT FROM OLD.id OR
					NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					NEW.payload_json->>'requestDigestSha256' IS DISTINCT FROM
						OLD.payload_json->>'requestDigestSha256' OR
					NEW.version <> OLD.version + 1 THEN
					RAISE EXCEPTION 'PDF export identity or archived state is immutable';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f24_export_immutable')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_document_export_jobs_f24');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		const hasData: unknown = rows[0]?.has_data;
		if (typeof hasData !== 'boolean' || hasData) {
			throw new Error('PDF export rollback blocked: preserve render manifests first.');
		}
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f24_export_guard')}()`);
	}
}
