import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nDlpVault1796655486756 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const runs = escape.tableName('nrj8n_dlp_redaction_pipes_f56'),
			values = escape.tableName('nrj8n_dlp_values_f56');
		await runQuery(`CREATE TABLE ${runs}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('ready','blocked','archived')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			workflow_id TEXT GENERATED ALWAYS AS (payload_json->>'workflowId') STORED NOT NULL,
			destination_type TEXT GENERATED ALWAYS AS (payload_json->>'destinationType') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['workflowId','destinationType','mode','policyDigest','detectorProfileDigest','reason',
				'redactedEntityCount','entityTypes','observedScannerMs','expiresAtMs','auditStatus'] AND
				NOT(payload_json ?| ARRAY['rawPayloadText','sanitizedPayloadText','vaultTokens','plaintext','ciphertext']) AND
				payload_json->>'policyDigest'~'^[a-f0-9]{64}$' AND payload_json->>'detectorProfileDigest'~'^[a-f0-9]{64}$' AND
				(payload_json->>'redactedEntityCount')::integer BETWEEN 0 AND 1024 AND jsonb_typeof(payload_json->'entityTypes')='array'),
			CHECK(status<>'ready' OR payload_json->>'reason' IN('redacted','tokenized','no_findings')),
			CHECK(status<>'blocked' OR payload_json->>'reason' IN('sensitive_blocked','unsupported_encoding','detector_unavailable','detector_invalid','vault_key_unavailable','payload_limit'))
		)`);
		await runQuery(`CREATE TABLE ${values}(
			tenant_id TEXT NOT NULL,run_id TEXT NOT NULL,item_id TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN('output','token')),
			entity_types JSONB NOT NULL CHECK(jsonb_typeof(entity_types)='array'),envelope_json JSONB NOT NULL,expires_at_ms BIGINT NOT NULL CHECK(expires_at_ms>0),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(tenant_id,run_id,item_id),
			FOREIGN KEY(tenant_id,run_id) REFERENCES ${runs}(tenant_id,id) ON DELETE RESTRICT,
			CHECK((kind='output' AND item_id='output' AND jsonb_array_length(entity_types)=0)
				OR(kind='token' AND item_id~'^[a-f0-9-]{36}$' AND jsonb_array_length(entity_types)>0)),
			CHECK(jsonb_typeof(envelope_json)='object' AND envelope_json ?& ARRAY['algorithm','keyId','ivHex','tagHex','ciphertextHex'] AND
				envelope_json->>'algorithm'='AES-256-GCM' AND envelope_json->>'ivHex'~'^[a-f0-9]{24}$' AND
				envelope_json->>'tagHex'~'^[a-f0-9]{32}$' AND envelope_json->>'ciphertextHex'~'^[a-f0-9]+$')
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f56_expiry')} ON ${values}(tenant_id,expires_at_ms)`,
		);
		const valueGuard = escape.functionName('nrj8n_f56_value_guard');
		await runQuery(`CREATE FUNCTION ${valueGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='UPDATE' THEN RAISE EXCEPTION 'DLP sealed values are immutable'; END IF;
				IF TG_OP='DELETE' THEN
					IF OLD.expires_at_ms>floor(extract(epoch FROM clock_timestamp())*1000) THEN RAISE EXCEPTION 'DLP sealed value has not expired'; END IF;
					RETURN OLD;
				END IF;
				IF NOT EXISTS(SELECT 1 FROM ${runs} r WHERE r.tenant_id=NEW.tenant_id AND r.id=NEW.run_id AND r.status='ready'
					AND (r.payload_json->>'expiresAtMs')::bigint=NEW.expires_at_ms)
				THEN RAISE EXCEPTION 'DLP sealed value requires matching ready run and expiry'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f56_value_immutable')} BEFORE INSERT OR UPDATE OR DELETE ON ${values}
			FOR EACH ROW EXECUTE FUNCTION ${valueGuard}()`);
		const runGuard = escape.functionName('nrj8n_f56_run_guard');
		await runQuery(`CREATE FUNCTION ${runGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'DLP audit history cannot be deleted'; END IF;
				IF OLD.status='archived' OR (NEW.status<>OLD.status AND NEW.status<>'archived') OR NEW.version<>OLD.version+1 OR
					NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.idempotency_key<>OLD.idempotency_key OR
					(NEW.payload_json-'auditStatus') IS DISTINCT FROM (OLD.payload_json-'auditStatus')
				THEN RAISE EXCEPTION 'Invalid DLP audit transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f56_audit_immutable')} BEFORE UPDATE OR DELETE ON ${runs}
			FOR EACH ROW EXECUTE FUNCTION ${runGuard}()`);
		const outputGuard = escape.functionName('nrj8n_f56_output_required');
		await runQuery(`CREATE FUNCTION ${outputGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF NEW.status='ready' AND (NEW.payload_json->>'expiresAtMs')::bigint>floor(extract(epoch FROM clock_timestamp())*1000)
					AND NOT EXISTS(SELECT 1 FROM ${values} v WHERE v.tenant_id=NEW.tenant_id AND v.run_id=NEW.id AND v.kind='output')
				THEN RAISE EXCEPTION 'Ready DLP run requires sealed output'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE CONSTRAINT TRIGGER ${escape.triggerName('nrj8n_f56_output_guard')} AFTER INSERT OR UPDATE ON ${runs}
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ${outputGuard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const runs = escape.tableName('nrj8n_dlp_redaction_pipes_f56'),
			values = escape.tableName('nrj8n_dlp_values_f56');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${runs}) OR EXISTS(SELECT 1 FROM ${values}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('DLP rollback blocked: preserve audit history.');
		await runQuery(`DROP TABLE ${values}`);
		await runQuery(`DROP TABLE ${runs}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f56_value_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f56_run_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f56_output_required')}()`);
	}
}
