import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nCdcReceiptStore1796655486752 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const batches = escape.tableName('nrj8n_cdc_stream_batches_f52');
		const offsets = escape.tableName('nrj8n_cdc_stream_offsets_f52');
		const events = escape.tableName('nrj8n_cdc_events_f52');
		const receipts = escape.tableName('nrj8n_cdc_index_receipts_f52');
		await runQuery(`CREATE TABLE ${batches}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			payload JSONB NOT NULL,created_by TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),
			CHECK(jsonb_typeof(payload)='object' AND payload ?& ARRAY['sourceType','streamName','fromCursor','toCursor','targets','batchDigestSha256',
				'actualDocumentCount','newEventCount','deduplicatedEventCount','expectedTargetReceipts','indexedTargetReceipts','streamStatus','endToEndLatencyMs','latencySlaMet','createdBy'] AND
				NOT(payload ?| ARRAY['sampleDocuments','scrubbedSampleDocuments','r22AclTags','queuePressurePercent']) AND
				payload->>'createdBy'=created_by AND payload->>'batchDigestSha256'~'^[a-f0-9]{64}$' AND
				(payload->>'actualDocumentCount')::integer BETWEEN 1 AND 2000 AND
				(payload->>'newEventCount')::integer>=0 AND (payload->>'deduplicatedEventCount')::integer>=0 AND
				(payload->>'actualDocumentCount')::integer=(payload->>'newEventCount')::integer+(payload->>'deduplicatedEventCount')::integer AND
				jsonb_array_length(payload->'targets') BETWEEN 1 AND 2 AND
				(payload->>'expectedTargetReceipts')::integer=(payload->>'newEventCount')::integer*jsonb_array_length(payload->'targets') AND
				(payload->>'indexedTargetReceipts')::integer BETWEEN 0 AND (payload->>'expectedTargetReceipts')::integer AND
				((payload->>'streamStatus'='completed')=((payload->>'expectedTargetReceipts')::integer=(payload->>'indexedTargetReceipts')::integer)) AND
				payload->>'streamStatus' IN('queued','completed') AND
				(payload->>'streamStatus'<>'queued' OR (payload->'endToEndLatencyMs'='null'::jsonb AND payload->'latencySlaMet'='null'::jsonb)))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f52_batches_recent')} ON ${batches}(tenant_id,updated_at DESC)`,
		);
		await runQuery(`CREATE TABLE ${offsets}(
			tenant_id TEXT NOT NULL,source_type TEXT NOT NULL CHECK(source_type IN('postgres_wal','google_drive','slack','notion','git','arxiv')),
			stream_name TEXT NOT NULL,committed_cursor TEXT NOT NULL,targets JSONB NOT NULL,
			last_order BIGINT NOT NULL DEFAULT 0 CHECK(last_order BETWEEN 0 AND 9007199254740990),
			pending_batch_id TEXT,paused BOOLEAN NOT NULL DEFAULT FALSE,
			PRIMARY KEY(tenant_id,source_type,stream_name),FOREIGN KEY(tenant_id,pending_batch_id) REFERENCES ${batches}(tenant_id,id) ON DELETE RESTRICT,
			CHECK(jsonb_typeof(targets)='array' AND jsonb_array_length(targets) BETWEEN 1 AND 2)
		)`);
		await runQuery(`CREATE TABLE ${events}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,source_type TEXT NOT NULL,stream_name TEXT NOT NULL,event_id TEXT NOT NULL,
			document_id TEXT NOT NULL,source_revision TEXT NOT NULL,operation TEXT NOT NULL CHECK(operation IN('upsert','delete')),
			content_ref TEXT,content_digest CHAR(64) CHECK(content_digest~'^[a-f0-9]{64}$'),observed_at TIMESTAMPTZ NOT NULL,
			source_order BIGINT NOT NULL CHECK(source_order BETWEEN 1 AND 9007199254740990),
			acl_tags JSONB NOT NULL,acl_version TEXT NOT NULL,event_digest CHAR(64) NOT NULL CHECK(event_digest~'^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),UNIQUE(tenant_id,id),
			UNIQUE(tenant_id,source_type,stream_name,event_id),UNIQUE(tenant_id,source_type,stream_name,source_order),
			FOREIGN KEY(tenant_id,source_type,stream_name) REFERENCES ${offsets}(tenant_id,source_type,stream_name) ON DELETE RESTRICT,
			CHECK((operation='upsert' AND content_ref IS NOT NULL AND content_digest IS NOT NULL) OR
				(operation='delete' AND content_ref IS NULL AND content_digest IS NULL)),
			CHECK(jsonb_typeof(acl_tags)='array' AND jsonb_array_length(acl_tags) BETWEEN 1 AND 64)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f52_event_order')} ON ${events}(tenant_id,source_type,stream_name,document_id,source_order)`,
		);
		await runQuery(`CREATE TABLE ${receipts}(
			tenant_id TEXT NOT NULL,event_row_id TEXT NOT NULL,target TEXT NOT NULL CHECK(target IN('r24_meilisearch','r42_lightrag')),
			batch_id TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('queued','indexed')),attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
			receipt_digest CHAR(64) CHECK(receipt_digest~'^[a-f0-9]{64}$'),redacted_count INTEGER NOT NULL DEFAULT 0 CHECK(redacted_count>=0),
			policy_version TEXT,redacted_digest CHAR(64) CHECK(redacted_digest~'^[a-f0-9]{64}$'),indexed_at TIMESTAMPTZ,
			PRIMARY KEY(tenant_id,event_row_id,target),
			FOREIGN KEY(tenant_id,event_row_id) REFERENCES ${events}(tenant_id,id) ON DELETE RESTRICT,
			FOREIGN KEY(tenant_id,batch_id) REFERENCES ${batches}(tenant_id,id) ON DELETE RESTRICT,
			CHECK((status='indexed' AND receipt_digest IS NOT NULL AND indexed_at IS NOT NULL AND attempts>0) OR
				(status='queued' AND receipt_digest IS NULL AND indexed_at IS NULL AND policy_version IS NULL AND redacted_digest IS NULL AND redacted_count=0))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f52_receipt_pending')} ON ${receipts}(tenant_id,status,batch_id)`,
		);
		const eventGuard = escape.functionName('nrj8n_f52_event_guard');
		await runQuery(`CREATE FUNCTION ${eventGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'CDC source event identity is immutable'; END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f52_event_immutable')} BEFORE UPDATE OR DELETE ON ${events} FOR EACH ROW EXECUTE FUNCTION ${eventGuard}()`,
		);
		const receiptGuard = escape.functionName('nrj8n_f52_receipt_guard');
		await runQuery(`CREATE FUNCTION ${receiptGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			DECLARE op TEXT;
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'CDC target receipts are immutable'; END IF;
				IF TG_OP='INSERT' THEN
					IF NOT EXISTS(SELECT 1 FROM ${events} e JOIN ${batches} b ON b.tenant_id=e.tenant_id
						WHERE e.tenant_id=NEW.tenant_id AND e.id=NEW.event_row_id AND b.id=NEW.batch_id
						AND e.source_type=b.payload->>'sourceType' AND e.stream_name=b.payload->>'streamName'
						AND b.payload->'targets' ? NEW.target) OR NEW.status<>'queued' THEN RAISE EXCEPTION 'Invalid CDC target intent'; END IF;
					RETURN NEW;
				END IF;
				IF OLD.status='indexed' OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.event_row_id IS DISTINCT FROM OLD.event_row_id OR
					NEW.batch_id IS DISTINCT FROM OLD.batch_id OR NEW.target IS DISTINCT FROM OLD.target OR NEW.attempts<>OLD.attempts+1 THEN
					RAISE EXCEPTION 'CDC target receipt transition invalid'; END IF;
				IF NEW.status='indexed' THEN
					SELECT operation INTO op FROM ${events} WHERE tenant_id=NEW.tenant_id AND id=NEW.event_row_id;
					IF (op='upsert' AND (NEW.policy_version IS NULL OR NEW.redacted_digest IS NULL)) OR
						(op='delete' AND (NEW.policy_version IS NOT NULL OR NEW.redacted_digest IS NOT NULL OR NEW.redacted_count<>0)) THEN
						RAISE EXCEPTION 'CDC index receipt lacks DLP evidence or tombstone'; END IF;
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f52_receipt_guard')} BEFORE INSERT OR UPDATE OR DELETE ON ${receipts}
			FOR EACH ROW EXECUTE FUNCTION ${receiptGuard}()`);
		const batchGuard = escape.functionName('nrj8n_f52_batch_guard');
		await runQuery(`CREATE FUNCTION ${batchGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'CDC batch history is immutable'; END IF;
				IF OLD.payload->>'streamStatus'='completed' OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.id IS DISTINCT FROM OLD.id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR NEW.created_by IS DISTINCT FROM OLD.created_by OR NEW.version<>OLD.version+1 OR
					(NEW.payload-ARRAY['indexedTargetReceipts','piiRedactedCount','streamStatus','endToEndLatencyMs','latencySlaMet','degradedFallbackUsed','cloudEvent']) IS DISTINCT FROM
					(OLD.payload-ARRAY['indexedTargetReceipts','piiRedactedCount','streamStatus','endToEndLatencyMs','latencySlaMet','degradedFallbackUsed','cloudEvent']) OR
					(NEW.payload->>'indexedTargetReceipts')::integer < (OLD.payload->>'indexedTargetReceipts')::integer THEN
					RAISE EXCEPTION 'CDC batch receipt state invalid'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f52_batch_immutable')} BEFORE UPDATE OR DELETE ON ${batches} FOR EACH ROW EXECUTE FUNCTION ${batchGuard}()`,
		);
		const offsetGuard = escape.functionName('nrj8n_f52_offset_guard');
		await runQuery(`CREATE FUNCTION ${offsetGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'CDC source cursor cannot be deleted'; END IF;
				IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.source_type IS DISTINCT FROM OLD.source_type OR NEW.stream_name IS DISTINCT FROM OLD.stream_name OR
					NEW.targets IS DISTINCT FROM OLD.targets OR NEW.last_order<OLD.last_order THEN RAISE EXCEPTION 'CDC source identity or order changed'; END IF;
				IF NEW.committed_cursor IS DISTINCT FROM OLD.committed_cursor AND NOT EXISTS(
					SELECT 1 FROM ${batches} b WHERE b.tenant_id=OLD.tenant_id AND b.payload->>'sourceType'=OLD.source_type AND
						b.payload->>'streamName'=OLD.stream_name AND b.payload->>'fromCursor'=OLD.committed_cursor AND
						b.payload->>'toCursor'=NEW.committed_cursor AND b.payload->>'streamStatus'='completed' AND
						(OLD.pending_batch_id IS NULL OR b.id=OLD.pending_batch_id)) THEN RAISE EXCEPTION 'CDC cursor cannot advance before actual target receipts'; END IF;
				IF OLD.pending_batch_id IS NOT NULL AND NEW.pending_batch_id IS DISTINCT FROM OLD.pending_batch_id AND NOT EXISTS(
					SELECT 1 FROM ${batches} b WHERE b.tenant_id=OLD.tenant_id AND b.id=OLD.pending_batch_id AND b.payload->>'streamStatus'='completed') THEN
					RAISE EXCEPTION 'CDC pending batch has incomplete receipts'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f52_offset_immutable')} BEFORE UPDATE OR DELETE ON ${offsets} FOR EACH ROW EXECUTE FUNCTION ${offsetGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const batches = escape.tableName('nrj8n_cdc_stream_batches_f52'),
			offsets = escape.tableName('nrj8n_cdc_stream_offsets_f52');
		const events = escape.tableName('nrj8n_cdc_events_f52'),
			receipts = escape.tableName('nrj8n_cdc_index_receipts_f52');
		const rows = await runQuery<
			Array<{ has_data: boolean }>
		>(`SELECT EXISTS(SELECT 1 FROM ${batches}) OR EXISTS(SELECT 1 FROM ${offsets}) OR
			EXISTS(SELECT 1 FROM ${events}) OR EXISTS(SELECT 1 FROM ${receipts}) AS has_data`);
		const data: unknown = rows[0]?.has_data;
		if (typeof data !== 'boolean' || data)
			throw new Error('CDC rollback blocked: preserve source offsets and index receipts.');
		await runQuery(`DROP TABLE ${receipts}`);
		await runQuery(`DROP TABLE ${events}`);
		await runQuery(`DROP TABLE ${offsets}`);
		await runQuery(`DROP TABLE ${batches}`);
		for (const name of [
			'nrj8n_f52_offset_guard',
			'nrj8n_f52_batch_guard',
			'nrj8n_f52_receipt_guard',
			'nrj8n_f52_event_guard',
		]) {
			await runQuery(`DROP FUNCTION ${escape.functionName(name)}()`);
		}
	}
}
