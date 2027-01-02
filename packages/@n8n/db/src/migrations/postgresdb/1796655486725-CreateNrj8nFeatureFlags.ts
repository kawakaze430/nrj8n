import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nFeatureFlags1796655486725 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const flags = escape.tableName('nrj8n_experiment_assignments_f25');
		await runQuery(`CREATE TABLE ${flags}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('active','paused','killed','archived')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			flag_key TEXT GENERATED ALWAYS AS (payload_json->>'flagKey') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,flag_key),
			CHECK(flag_key~'^[a-z0-9_.-]{2,128}$'),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['flagKey','rolloutPercent','salt','variants','requiredAudiences'] AND
				payload_json->>'salt'~'^[a-f0-9]{64}$' AND jsonb_typeof(payload_json->'rolloutPercent')='number' AND
				(payload_json->>'rolloutPercent')::integer BETWEEN 0 AND 100 AND jsonb_typeof(payload_json->'variants')='array' AND
				jsonb_typeof(payload_json->'requiredAudiences')='array' AND
				(NOT(payload_json ? 'algorithm') OR COALESCE(payload_json->>'algorithm','') IN ('sha256-v1','murmur3-x86-32-v1')))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f25_flags_recent')} ON ${flags}(tenant_id,updated_at DESC)`,
		);
		const guard = escape.functionName('nrj8n_f25_flag_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Feature flags cannot be deleted; archive instead'; END IF;
				IF OLD.status='archived' OR NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.idempotency_key<>OLD.idempotency_key
				OR NEW.version<>OLD.version+1 OR (NEW.payload_json-ARRAY['rolloutPercent','requiredAudiences']) IS DISTINCT FROM
					(OLD.payload_json-ARRAY['rolloutPercent','requiredAudiences'])
				OR (OLD.status='killed' AND NEW.status='paused') THEN RAISE EXCEPTION 'Invalid feature flag transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f25_flag_history_guard')} BEFORE UPDATE OR DELETE ON ${flags}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const flags = escape.tableName('nrj8n_experiment_assignments_f25');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${flags}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Feature flag rollback blocked: retain rollout identities.');
		await runQuery(`DROP TABLE ${flags}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f25_flag_guard')}()`);
	}
}
