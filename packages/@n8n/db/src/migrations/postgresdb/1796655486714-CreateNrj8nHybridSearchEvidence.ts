import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nHybridSearchEvidence1796655486714 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_hybrid_search_index_f14');
		await runQuery(`CREATE TABLE ${t}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,index_name TEXT NOT NULL,document_id TEXT NOT NULL,revision TEXT NOT NULL,
			document_json JSONB NOT NULL CHECK(jsonb_typeof(document_json)='object'),document_digest CHAR(64) NOT NULL CHECK(document_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('pending','degraded_lexical','indexed')),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),receipt_json JSONB,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,index_name,document_id,revision),
			CHECK((status='pending' AND receipt_json IS NULL) OR(status IN('indexed','degraded_lexical') AND (receipt_json->'lexicalIndexed'='true'::jsonb AND (status='indexed')=(receipt_json->'vectorIndexed'='true'::jsonb)) IS TRUE)),
			CHECK(receipt_json IS NULL OR (receipt_json->>'tenantId'=tenant_id AND receipt_json->>'indexName'=index_name AND receipt_json->>'documentId'=document_id AND receipt_json->>'revision'=revision AND receipt_json->>'contentDigest'=document_json->>'contentDigest' AND receipt_json->>'aclDigest'=document_json->>'aclDigest') IS TRUE)
		)`);
		const g = escape.functionName('nrj8n_f14_index_guard');
		await runQuery(`CREATE FUNCTION ${g}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Search index evidence immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.index_name,NEW.document_id,NEW.revision,NEW.document_json,NEW.document_digest,NEW.created_at) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.index_name,OLD.document_id,OLD.revision,OLD.document_json,OLD.document_digest,OLD.created_at)
				OR OLD.status='indexed' OR NEW.status='pending' OR NEW.version<>OLD.version+1 THEN RAISE EXCEPTION 'Invalid index transition'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f14_index_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${g}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_hybrid_search_index_f14'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Search rollback blocked: preserve source ACL and receipt evidence.');
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f14_index_guard')}()`);
	}
}
