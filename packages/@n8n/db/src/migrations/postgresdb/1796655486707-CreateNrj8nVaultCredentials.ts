import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nVaultCredentials1796655486707 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f07_state_f07');
		await runQuery(`CREATE TABLE ${table}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN ('active','revoked')),payload_json JSONB NOT NULL,
			audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,idempotency_key),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['credentialName','provider','oauthScopes','expiresAt','revision','envelope'] AND
				NOT(payload_json ?| ARRAY['secretValue','secretFingerprintSha256','newSecretValue','plaintext','encryptedSecret']) AND
				(payload_json->>'revision')::integer=version AND jsonb_typeof(payload_json->'oauthScopes')='array' AND
				(payload_json->>'expiresAt') IS NOT NULL),
			CHECK((status='revoked' AND payload_json->'envelope'='null'::jsonb) OR
				(status='active' AND jsonb_typeof(payload_json->'envelope')='object'
				AND payload_json->'envelope' ?& ARRAY['algorithm','keyId','data','wrappedKey']
				AND payload_json->'envelope'->>'algorithm'='AES-256-GCM'
				AND jsonb_typeof(payload_json->'envelope'->'wrappedKey')='object'
				AND (((payload_json->'envelope'->'wrappedKey') ?& ARRAY['iv','tag','ciphertext']
					AND NOT ((payload_json->'envelope'->'wrappedKey') ? 'kind')
					AND COALESCE(payload_json->'envelope'->'wrappedKey'->>'iv','') ~ '^[a-f0-9]{24}$'
					AND COALESCE(payload_json->'envelope'->'wrappedKey'->>'tag','') ~ '^[a-f0-9]{32}$'
					AND COALESCE(payload_json->'envelope'->'wrappedKey'->>'ciphertext','') ~ '^[a-f0-9]{64}$')
					OR (COALESCE(payload_json->'envelope'->'wrappedKey'->>'kind','')='aws-kms-v1'
					AND (payload_json->'envelope'->'wrappedKey') ?& ARRAY['kind','ciphertext']
					AND jsonb_typeof(payload_json->'envelope'->'wrappedKey'->'ciphertext')='string'
					AND length(payload_json->'envelope'->'wrappedKey'->>'ciphertext') BETWEEN 4 AND 16384
					AND payload_json->'envelope'->'wrappedKey'->>'ciphertext' ~ '^[A-Za-z0-9+/]+={0,2}$'))))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f07_credential_recent')} ON ${table}(tenant_id,updated_at DESC)`,
		);
		const guard = escape.functionName('nrj8n_f07_credential_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Credential revocation history cannot be deleted'; END IF;
				IF OLD.status='revoked' OR NEW.version<>OLD.version+1 OR NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id
					OR NEW.idempotency_key<>OLD.idempotency_key OR NEW.payload_json->>'provider' IS DISTINCT FROM OLD.payload_json->>'provider'
				THEN RAISE EXCEPTION 'Invalid credential transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f07_revocation_guard')} BEFORE UPDATE OR DELETE ON ${table}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f07_state_f07');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Vault rollback blocked: preserve credential revocation history.');
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f07_credential_guard')}()`);
	}
}
