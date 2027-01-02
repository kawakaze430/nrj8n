import type { MigrationContext, ReversibleMigration } from '../migration-types';

/** Registered, prefixed PostgreSQL storage for R03-F16. */
export class CreateNrj8nFrozenSdkContracts1796655486716 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_frozen_sdk_contracts_f16');
		await runQuery(`CREATE TABLE ${table} (
			id UUID PRIMARY KEY,
			tenant_id VARCHAR(128) NOT NULL,
			idempotency_key VARCHAR(256) NOT NULL,
			status VARCHAR(64) NOT NULL CHECK (status IN ('frozen', 'deprecated', 'superseded')),
			payload_json JSONB NOT NULL,
			audit_checksum CHAR(64) NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id, idempotency_key),
			CHECK (jsonb_typeof(payload_json) = 'object' AND
				payload_json ?& ARRAY['contractName', 'protocol', 'semver', 'targetLanguages',
					'specDigestSha256', 'specDocument', 'frozen'] AND
				jsonb_typeof(payload_json->'contractName') = 'string' AND
				jsonb_typeof(payload_json->'protocol') = 'string' AND
				jsonb_typeof(payload_json->'semver') = 'string' AND
				jsonb_typeof(payload_json->'targetLanguages') = 'array' AND
				jsonb_typeof(payload_json->'specDigestSha256') = 'string' AND
				jsonb_typeof(payload_json->'specDocument') = 'object' AND
				payload_json->'frozen' = 'true'::jsonb AND
				payload_json->>'specDigestSha256' ~ '^[0-9a-f]{64}$')
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f16_tenant_created')}
			ON ${table} (tenant_id, created_at DESC)`);
		await runQuery(`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f16_contract_version')}
			ON ${table} (tenant_id, (payload_json->>'contractName'),
				(payload_json->>'protocol'), (payload_json->>'semver'))`);

		const guard = escape.functionName('nrj8n_f16_contract_immutable');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP = 'DELETE' THEN
					RAISE EXCEPTION 'Frozen SDK contracts cannot be deleted';
				END IF;
				IF NEW.version <> OLD.version + 1 OR
					(OLD.status = 'superseded' AND NEW.status <> OLD.status) OR
					(OLD.status = 'deprecated' AND NEW.status = 'frozen') THEN
					RAISE EXCEPTION 'Frozen SDK lifecycle is forward-only';
				END IF;
				IF NEW.id IS DISTINCT FROM OLD.id OR
					NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					(NEW.payload_json - ARRAY['deprecationNotice', 'degradedFallbackUsed'])
						IS DISTINCT FROM
					(OLD.payload_json - ARRAY['deprecationNotice', 'degradedFallbackUsed']) THEN
					RAISE EXCEPTION 'Frozen SDK contract content is immutable';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f16_contract_guard')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_frozen_sdk_contracts_f16');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		const hasData: unknown = rows[0]?.has_data;
		if (typeof hasData !== 'boolean' || hasData) {
			throw new Error('Frozen SDK migration rollback blocked: preserve published contracts first.');
		}
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f16_contract_immutable')}()`);
	}
}
