import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nUsageEvidence1796655486711 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const events = escape.tableName('nrj8n_telemetry_metering_f11'),
			rollups = escape.tableName('nrj8n_usage_rollups_f11');
		await runQuery(`CREATE TABLE ${events}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('ingested','exported')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			event_digest CHAR(64) NOT NULL CHECK(event_digest~'^[a-f0-9]{64}$'),usage_day DATE NOT NULL,duration_ms BIGINT NOT NULL CHECK(duration_ms>=0),
			signer_key_id TEXT NOT NULL,signature_hex CHAR(128) NOT NULL CHECK(signature_hex~'^[a-f0-9]{128}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			acknowledged_at TIMESTAMPTZ,acknowledged_by TEXT,export_receipt_json JSONB,
			source TEXT GENERATED ALWAYS AS (payload_json->>'source') STORED NOT NULL,
			event_id TEXT GENERATED ALWAYS AS (payload_json->>'eventId') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,source,event_id),
			CHECK(audit_checksum=event_digest AND payload_json->>'tenantId'=tenant_id AND jsonb_typeof(payload_json)='object' AND
				payload_json ?& ARRAY['tenantId','source','eventId','workflowId','executionId','traceId','spanId','spanName','severity','unitKind','units','billable',
					'startedAtMs','endedAtMs','errorCode','attributes'] AND NOT(payload_json ?| ARRAY['prompt','rawError','rawPayload','tokenValue']) AND
				(payload_json->>'units')::bigint BETWEEN 0 AND 1000000000000),
			CHECK((acknowledged_at IS NULL)=(acknowledged_by IS NULL)),
			CHECK((status='ingested' AND export_receipt_json IS NULL) OR(status='exported' AND jsonb_typeof(export_receipt_json)='object'))
		)`);
		await runQuery(`CREATE TABLE ${rollups}(
			tenant_id TEXT NOT NULL,usage_day DATE NOT NULL,unit_kind TEXT NOT NULL CHECK(unit_kind IN('exec','tokens','api_call','bytes')),billable BOOLEAN NOT NULL,
			units BIGINT NOT NULL CHECK(units>=0),event_count BIGINT NOT NULL CHECK(event_count>0),
			PRIMARY KEY(tenant_id,usage_day,unit_kind,billable)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f11_usage_recent')} ON ${events}(tenant_id,usage_day,created_at)`,
		);
		const guard = escape.functionName('nrj8n_f11_usage_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Canonical usage evidence is immutable'; END IF;
				IF NEW.version<>OLD.version+1 OR ROW(NEW.id,NEW.tenant_id,NEW.idempotency_key,NEW.payload_json,NEW.audit_checksum,NEW.event_digest,NEW.usage_day,NEW.duration_ms,NEW.signer_key_id,NEW.signature_hex,NEW.created_at) IS DISTINCT FROM
					ROW(OLD.id,OLD.tenant_id,OLD.idempotency_key,OLD.payload_json,OLD.audit_checksum,OLD.event_digest,OLD.usage_day,OLD.duration_ms,OLD.signer_key_id,OLD.signature_hex,OLD.created_at) OR
					(OLD.status='exported' AND NEW.status<>'exported') OR
					(OLD.export_receipt_json IS NOT NULL AND NEW.export_receipt_json IS DISTINCT FROM OLD.export_receipt_json) OR
					(OLD.acknowledged_at IS NOT NULL AND (NEW.acknowledged_at IS DISTINCT FROM OLD.acknowledged_at OR NEW.acknowledged_by IS DISTINCT FROM OLD.acknowledged_by))
				THEN RAISE EXCEPTION 'Invalid usage evidence transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f11_usage_immutable')} BEFORE UPDATE OR DELETE ON ${events}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const events = escape.tableName('nrj8n_telemetry_metering_f11'),
			rollups = escape.tableName('nrj8n_usage_rollups_f11');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${events}) OR EXISTS(SELECT 1 FROM ${rollups}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Usage rollback blocked: preserve billing evidence.');
		await runQuery(`DROP TABLE ${rollups}`);
		await runQuery(`DROP TABLE ${events}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f11_usage_guard')}()`);
	}
}
