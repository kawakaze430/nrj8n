import type { MigrationContext, ReversibleMigration } from '../migration-types';

/** Registered F23 grant storage. Bearer tokens and signing keys are never persisted here. */
export class CreateNrj8nAnalyticsGrants1796655486723 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_report_schedules_f23');
		await runQuery(`CREATE TABLE ${table} (
			id UUID PRIMARY KEY,
			tenant_id VARCHAR(128) NOT NULL,
			idempotency_key VARCHAR(256) NOT NULL,
			status VARCHAR(64) NOT NULL CHECK (status IN ('active','paused','revoked')),
			payload_json JSONB NOT NULL,
			audit_checksum VARCHAR(64) NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id, idempotency_key),
			UNIQUE (tenant_id, id),
			CHECK (jsonb_typeof(payload_json) = 'object' AND
				payload_json ?& ARRAY['dashboardName','datasetId','allowedOrigins','widgetSlugs',
					'embedTtlSeconds','tokenVersion','requestDigestSha256'] AND
				NOT (payload_json ?| ARRAY['embedJwtPreview','token','privateKey','signingSecret']) AND
				jsonb_typeof(payload_json->'dashboardName') = 'string' AND
				jsonb_typeof(payload_json->'datasetId') = 'string' AND
				jsonb_typeof(payload_json->'allowedOrigins') = 'array' AND
				jsonb_typeof(payload_json->'widgetSlugs') = 'array' AND
				jsonb_typeof(payload_json->'embedTtlSeconds') = 'number' AND
				jsonb_typeof(payload_json->'tokenVersion') = 'number' AND
				jsonb_typeof(payload_json->'requestDigestSha256') = 'string' AND
				(payload_json->>'embedTtlSeconds')::integer BETWEEN 60 AND 900 AND
				(payload_json->>'tokenVersion')::integer > 0 AND
				(payload_json->>'requestDigestSha256') ~ '^[a-f0-9]{64}$')
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f23_tenant_created')}
			ON ${table} (tenant_id, created_at DESC)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f23_tenant_status')}
			ON ${table} (tenant_id, status)`);
		const schedule = escape.tableName('nrj8n_f23_refresh_jobs');
		await runQuery(`CREATE TABLE ${schedule}(
			tenant_id VARCHAR(128) NOT NULL,grant_id UUID NOT NULL,actor_id TEXT NOT NULL,grant_version INTEGER NOT NULL CHECK(grant_version>0),
			next_due TIMESTAMPTZ,available_at TIMESTAMPTZ,lease_id UUID,lease_until TIMESTAMPTZ,attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
			last_error TEXT,last_receipt CHAR(64),last_completed_at TIMESTAMPTZ,
			PRIMARY KEY(tenant_id,grant_id),FOREIGN KEY(tenant_id,grant_id) REFERENCES ${table}(tenant_id,id) ON DELETE CASCADE,
			CHECK((lease_id IS NULL)=(lease_until IS NULL)),CHECK((next_due IS NULL)=(available_at IS NULL)),
			CHECK(last_receipt IS NULL OR last_receipt~'^[a-f0-9]{64}$')
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f23_refresh_due')} ON ${schedule}(available_at) WHERE next_due IS NOT NULL`,
		);
		const guard = escape.functionName('nrj8n_f23_grant_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP = 'DELETE' THEN
					IF OLD.status <> 'revoked' THEN RAISE EXCEPTION 'Embed grant must be revoked before deletion'; END IF;
					RETURN OLD;
				END IF;
				IF OLD.status = 'revoked' OR NEW.id IS DISTINCT FROM OLD.id OR
					NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					NEW.version <> OLD.version + 1 OR
					(NEW.payload_json - ARRAY['embedTtlSeconds','tokenVersion','renderLatencyMs',
						'slaCompliant','cloudEvent','degradedFallbackUsed']) IS DISTINCT FROM
					(OLD.payload_json - ARRAY['embedTtlSeconds','tokenVersion','renderLatencyMs',
						'slaCompliant','cloudEvent','degradedFallbackUsed']) THEN
					RAISE EXCEPTION 'Embed grant identity or revoked state is immutable';
				END IF;
				IF (NEW.payload_json->>'tokenVersion')::integer < (OLD.payload_json->>'tokenVersion')::integer OR
					((NEW.status <> OLD.status OR
						NEW.payload_json->>'embedTtlSeconds' IS DISTINCT FROM OLD.payload_json->>'embedTtlSeconds') AND
						(NEW.payload_json->>'tokenVersion')::integer <= (OLD.payload_json->>'tokenVersion')::integer) THEN
					RAISE EXCEPTION 'Embed grant changes must invalidate prior tokens';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f23_grant_immutable')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_report_schedules_f23');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		const hasData: unknown = rows[0]?.has_data;
		if (typeof hasData !== 'boolean' || hasData) {
			throw new Error('Analytics grant rollback blocked: preserve grant records first.');
		}
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_f23_refresh_jobs')}`);
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f23_grant_guard')}()`);
	}
}
