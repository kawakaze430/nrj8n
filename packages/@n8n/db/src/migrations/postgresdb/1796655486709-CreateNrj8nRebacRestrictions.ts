import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nRebacRestrictions1796655486709 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const policies = escape.tableName('nrj8n_reliability_incidents_f09');
		await runQuery(`CREATE TABLE ${policies}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('DENIED','REMOTE_REQUIRED')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			resource_type TEXT GENERATED ALWAYS AS (payload_json->>'resourceType') STORED NOT NULL,
			resource_id TEXT GENERATED ALWAYS AS (payload_json->>'resourceId') STORED NOT NULL,
			relation TEXT GENERATED ALWAYS AS (payload_json->>'relation') STORED NOT NULL,
			subject_id TEXT GENERATED ALWAYS AS (payload_json->>'subjectId') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,resource_type,resource_id,relation,subject_id),
			CHECK(resource_type~'^[a-z][a-z0-9_]{0,63}$' AND relation~'^[a-z][a-z0-9_]{0,63}$' AND
			octet_length(resource_id) BETWEEN 1 AND 128 AND octet_length(subject_id) BETWEEN 1 AND 128),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['resourceType','resourceId','relation','subjectId','effect'] AND
				((status='DENIED' AND payload_json->>'effect'='deny') OR(status='REMOTE_REQUIRED' AND payload_json->>'effect'='allow')) AND
				NOT(payload_json ?| ARRAY['zedToken','evaluatedDecision','writeOperation']))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f09_policy_recent')} ON ${policies}(tenant_id,updated_at DESC)`,
		);
		const guard = escape.functionName('nrj8n_f09_policy_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'ReBAC restriction deletion prohibited; revoke with deny'; END IF;
				IF NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.idempotency_key<>OLD.idempotency_key OR NEW.version<>OLD.version+1 OR
					(NEW.payload_json-'effect') IS DISTINCT FROM (OLD.payload_json-'effect') THEN RAISE EXCEPTION 'ReBAC policy identity changed'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f09_policy_immutable_scope')} BEFORE UPDATE OR DELETE ON ${policies}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const policies = escape.tableName('nrj8n_reliability_incidents_f09');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${policies}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('ReBAC rollback blocked: retain tenant restrictions.');
		await runQuery(`DROP TABLE ${policies}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f09_policy_guard')}()`);
	}
}
