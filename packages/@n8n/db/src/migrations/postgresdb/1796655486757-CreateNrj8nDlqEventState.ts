import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nDlqEventState1796655486757 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const bucket = escape.tableName('nrj8n_dlq_error_triage_f57');
		const event = escape.tableName('nrj8n_dlq_events_f57');
		await runQuery(`CREATE TABLE ${bucket} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0),
			payload JSONB NOT NULL,
			created_by TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id,idempotency_key),
			UNIQUE (tenant_id,id),
			CHECK (jsonb_typeof(payload)='object' AND payload ?& ARRAY['workflowId','errorSignatureSha256',
				'failedEventCount','replayedEventCount','pendingEventCount','bucketStatus','replayRps','droppedCount'] AND
				NOT (payload ?| ARRAY['samplePayloadJson','patchedPayloadJson']) AND
				payload->>'errorSignatureSha256'=idempotency_key AND
				(payload->>'failedEventCount')::bigint >= 0 AND
				(payload->>'replayedEventCount')::bigint >= 0 AND
				(payload->>'pendingEventCount')::bigint >= 0 AND
				(payload->>'failedEventCount')::bigint=(payload->>'replayedEventCount')::bigint+(payload->>'pendingEventCount')::bigint AND
				(payload->>'droppedCount')::integer=0 AND
				(payload->>'replayRps')::integer BETWEEN 1 AND 1000 AND
				payload->>'bucketStatus' IN ('open','replay_pending','replayed','quarantined','resolved') AND
				(payload->>'bucketStatus' NOT IN ('resolved','replayed') OR (payload->>'pendingEventCount')::bigint=0))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f57_bucket_recent')} ON ${bucket} (tenant_id,updated_at DESC)`,
		);
		await runQuery(`CREATE TABLE ${event} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			bucket_id TEXT NOT NULL,
			workflow_id TEXT NOT NULL,
			event_id TEXT NOT NULL,
			payload_ref TEXT NOT NULL,
			payload_checksum CHAR(64) NOT NULL CHECK(payload_checksum ~ '^[a-f0-9]{64}$'),
			state TEXT NOT NULL CHECK(state IN ('captured','queued','replayed')),
			plan_digest CHAR(64) CHECK(plan_digest ~ '^[a-f0-9]{64}$'),
			patch_ref TEXT,
			patch_checksum CHAR(64) CHECK(patch_checksum ~ '^[a-f0-9]{64}$'),
			attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
			receipt_checksum CHAR(64) CHECK(receipt_checksum ~ '^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id,workflow_id,event_id),
			FOREIGN KEY (tenant_id,bucket_id) REFERENCES ${bucket} (tenant_id,id) ON DELETE RESTRICT,
			CHECK ((state='captured')=(plan_digest IS NULL)),
			CHECK ((state='replayed')=(receipt_checksum IS NOT NULL)),
			CHECK ((patch_ref IS NULL)=(patch_checksum IS NULL)),
			CHECK (state <> 'captured' OR (attempts=0 AND patch_ref IS NULL)),
			CHECK (state <> 'replayed' OR attempts > 0)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f57_event_bucket_state')} ON ${event} (tenant_id,bucket_id,state,event_id)`,
		);
		const itemGuard = escape.functionName('nrj8n_f57_event_guard');
		await runQuery(`CREATE FUNCTION ${itemGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'DLQ event history is immutable'; END IF;
				IF OLD.state='replayed' OR NEW.id IS DISTINCT FROM OLD.id OR
					NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.bucket_id IS DISTINCT FROM OLD.bucket_id OR
					NEW.workflow_id IS DISTINCT FROM OLD.workflow_id OR NEW.event_id IS DISTINCT FROM OLD.event_id OR
					NEW.payload_ref IS DISTINCT FROM OLD.payload_ref OR NEW.payload_checksum IS DISTINCT FROM OLD.payload_checksum OR
					(OLD.state='captured' AND (NEW.state<>'queued' OR NEW.attempts<>0)) OR
					(OLD.state='queued' AND (NEW.state NOT IN ('queued','replayed') OR NEW.attempts<>OLD.attempts+1 OR
						NEW.plan_digest IS DISTINCT FROM OLD.plan_digest OR NEW.patch_ref IS DISTINCT FROM OLD.patch_ref OR
						NEW.patch_checksum IS DISTINCT FROM OLD.patch_checksum)) THEN
					RAISE EXCEPTION 'DLQ event transition invalid';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f57_event_immutable')} BEFORE UPDATE OR DELETE ON ${event}
			FOR EACH ROW EXECUTE FUNCTION ${itemGuard}()`);
		const bucketGuard = escape.functionName('nrj8n_f57_bucket_guard');
		await runQuery(`CREATE FUNCTION ${bucketGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'DLQ bucket history is immutable'; END IF;
				IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR NEW.created_by IS DISTINCT FROM OLD.created_by OR
					NEW.version<>OLD.version+1 OR
					NEW.payload->>'workflowId' IS DISTINCT FROM OLD.payload->>'workflowId' OR
					(NEW.payload->>'failedEventCount')::bigint < (OLD.payload->>'failedEventCount')::bigint OR
					(NEW.payload->>'replayedEventCount')::bigint < (OLD.payload->>'replayedEventCount')::bigint THEN
					RAISE EXCEPTION 'DLQ bucket identity or counts are immutable';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f57_bucket_immutable')} BEFORE UPDATE OR DELETE ON ${bucket}
			FOR EACH ROW EXECUTE FUNCTION ${bucketGuard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const bucket = escape.tableName('nrj8n_dlq_error_triage_f57');
		const event = escape.tableName('nrj8n_dlq_events_f57');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${bucket}) OR EXISTS(SELECT 1 FROM ${event}) AS has_data`,
		);
		const data: unknown = rows[0]?.has_data;
		if (typeof data !== 'boolean' || data)
			throw new Error('DLQ rollback blocked: preserve failed-execution history first.');
		await runQuery(`DROP TABLE ${event}`);
		await runQuery(`DROP TABLE ${bucket}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f57_event_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f57_bucket_guard')}()`);
	}
}
