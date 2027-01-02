import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nStreamingEvidence1796655486762 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_streaming_file_iterators_f62');
		await runQuery(`CREATE TABLE ${t}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,
			descriptor_json JSONB NOT NULL CHECK(jsonb_typeof(descriptor_json)='object'),descriptor_digest CHAR(64) NOT NULL CHECK(descriptor_digest~'^[a-f0-9]{64}$'),
			chunk_rows INTEGER NOT NULL CHECK(chunk_rows BETWEEN 1 AND 256),status TEXT NOT NULL CHECK(status IN('pending','published')),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			receipt_json JSONB,peak_process_rss_bytes BIGINT CHECK(peak_process_rss_bytes>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			CHECK((status='pending' AND receipt_json IS NULL AND peak_process_rss_bytes IS NULL) OR(status='published' AND jsonb_typeof(receipt_json)='object')),
			CHECK(receipt_json IS NULL OR (receipt_json->>'tenantId'=tenant_id AND receipt_json->>'workflowId'=workflow_id AND receipt_json->>'streamId'=id AND receipt_json->>'sourceDigest'=descriptor_json->>'sha256'
				AND (receipt_json->>'bytes')::bigint=(descriptor_json->>'bytes')::bigint AND receipt_json->'published'='true'::jsonb) IS TRUE)
		)`);
		const guard = escape.functionName('nrj8n_f62_stream_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Stream publication evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workflow_id,NEW.descriptor_json,NEW.descriptor_digest,NEW.chunk_rows,NEW.created_at) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.workflow_id,OLD.descriptor_json,OLD.descriptor_digest,OLD.chunk_rows,OLD.created_at)
				OR OLD.status<>'pending' OR NEW.status<>'published' OR NEW.version<>OLD.version+1 THEN RAISE EXCEPTION 'Invalid stream publication transition'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f62_stream_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_streaming_file_iterators_f62'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error(
				'Streaming rollback blocked: preserve pinned source and publication receipt.',
			);
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f62_stream_guard')}()`);
	}
}
