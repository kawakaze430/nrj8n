import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nDedupWindows1796655486763 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const configs = escape.tableName('nrj8n_semantic_event_dedup_f63'),
			keys = escape.tableName('nrj8n_dedup_identities_f63'),
			events = escape.tableName('nrj8n_dedup_observations_f63');
		await runQuery(`CREATE TABLE ${configs}(
			id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,trigger_id TEXT NOT NULL,
			policy_json JSONB NOT NULL,key_commitment CHAR(64) NOT NULL CHECK(key_commitment~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('active','paused','archived')),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			total_observed BIGINT NOT NULL DEFAULT 0 CHECK(total_observed>=0),accepted_count BIGINT NOT NULL DEFAULT 0 CHECK(accepted_count>=0),
			duplicate_count BIGINT NOT NULL DEFAULT 0 CHECK(duplicate_count>=0),conflict_count BIGINT NOT NULL DEFAULT 0 CHECK(conflict_count>=0),
			blocked_count BIGINT NOT NULL DEFAULT 0 CHECK(blocked_count>=0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,trigger_id),
			CHECK(total_observed=accepted_count+duplicate_count+conflict_count+blocked_count),
			CHECK((policy_json ?& ARRAY['mode','windowMinutes','volatilePaths','keyId'] AND policy_json->>'mode' IN('exact_key','semantic_hash') AND
				(policy_json->>'windowMinutes')::int BETWEEN 1 AND 43200 AND jsonb_typeof(policy_json->'volatilePaths')='array' AND
				jsonb_array_length(policy_json->'volatilePaths')<=32 AND (policy_json->>'mode'<>'exact_key' OR jsonb_array_length(policy_json->'volatilePaths')=0)) IS TRUE)
		)`);
		await runQuery(`CREATE TABLE ${keys}(
			tenant_id TEXT NOT NULL,trigger_id TEXT NOT NULL,fingerprint CHAR(64) NOT NULL CHECK(fingerprint~'^[a-f0-9]{64}$'),
			payload_digest CHAR(64) NOT NULL CHECK(payload_digest~'^[a-f0-9]{64}$'),admission_id CHAR(64) NOT NULL CHECK(admission_id~'^[a-f0-9]{64}$'),
			expires_at TIMESTAMPTZ NOT NULL,PRIMARY KEY(tenant_id,trigger_id,fingerprint),
			FOREIGN KEY(tenant_id,trigger_id) REFERENCES ${configs}(tenant_id,trigger_id)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f63_expired')} ON ${keys}(tenant_id,trigger_id,expires_at)`,
		);
		await runQuery(`CREATE TABLE ${events}(
			tenant_id TEXT NOT NULL,trigger_id TEXT NOT NULL,observation_id TEXT NOT NULL,
			fingerprint CHAR(64) NOT NULL CHECK(fingerprint~'^[a-f0-9]{64}$'),payload_digest CHAR(64) NOT NULL CHECK(payload_digest~'^[a-f0-9]{64}$'),
			delivery_digest CHAR(64) NOT NULL CHECK(delivery_digest~'^[a-f0-9]{64}$'),decision TEXT NOT NULL CHECK(decision IN('accepted','duplicate','conflict','blocked')),
			admission_id CHAR(64) CHECK(admission_id~'^[a-f0-9]{64}$'),observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,trigger_id,observation_id),FOREIGN KEY(tenant_id,trigger_id) REFERENCES ${configs}(tenant_id,trigger_id),
			CHECK((decision IN('accepted','duplicate'))=(admission_id IS NOT NULL))
		)`);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f63_single_admission')} ON ${events}(tenant_id,trigger_id,admission_id) WHERE decision='accepted'`,
		);
		const configGuard = escape.functionName('nrj8n_f63_config_guard'),
			keyGuard = escape.functionName('nrj8n_f63_window_guard'),
			eventGuard = escape.functionName('nrj8n_f63_observation_guard');
		await runQuery(`CREATE FUNCTION ${configGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Dedup trigger history is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.trigger_id,NEW.key_commitment,NEW.created_at) IS DISTINCT FROM ROW(OLD.id,OLD.tenant_id,OLD.trigger_id,OLD.key_commitment,OLD.created_at) OR
				(NEW.policy_json-'windowMinutes') IS DISTINCT FROM (OLD.policy_json-'windowMinutes') OR
				(OLD.status='archived' AND NEW.status<>'archived') OR NEW.total_observed<OLD.total_observed OR
				NEW.accepted_count<OLD.accepted_count OR NEW.duplicate_count<OLD.duplicate_count OR NEW.conflict_count<OLD.conflict_count OR NEW.blocked_count<OLD.blocked_count
				THEN RAISE EXCEPTION 'Dedup fingerprint policy or metric evidence is immutable'; END IF;
			IF NEW.total_observed=OLD.total_observed+1 THEN
				IF NEW.version<>OLD.version OR NEW.status<>OLD.status OR NEW.policy_json IS DISTINCT FROM OLD.policy_json THEN RAISE EXCEPTION 'Invalid dedup observation transition'; END IF;
			ELSIF NEW.total_observed=OLD.total_observed THEN
				IF NEW.version<>OLD.version+1 OR OLD.status='archived' OR ROW(NEW.accepted_count,NEW.duplicate_count,NEW.conflict_count,NEW.blocked_count) IS DISTINCT FROM
					ROW(OLD.accepted_count,OLD.duplicate_count,OLD.conflict_count,OLD.blocked_count) THEN RAISE EXCEPTION 'Invalid dedup policy transition'; END IF;
			ELSE RAISE EXCEPTION 'Invalid dedup metric increment'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f63_config_immutable')} BEFORE UPDATE OR DELETE ON ${configs} FOR EACH ROW EXECUTE FUNCTION ${configGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${keyGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF OLD.expires_at>clock_timestamp() THEN RAISE EXCEPTION 'Active dedup window cannot be shortened or removed'; END IF;
			IF TG_OP='DELETE' THEN RETURN OLD; END IF;
			IF ROW(NEW.tenant_id,NEW.trigger_id,NEW.fingerprint) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.trigger_id,OLD.fingerprint) OR NEW.expires_at<=clock_timestamp()
				THEN RAISE EXCEPTION 'Invalid dedup window replacement'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f63_window_immutable')} BEFORE UPDATE OR DELETE ON ${keys} FOR EACH ROW EXECUTE FUNCTION ${keyGuard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${eventGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Dedup observation history is immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f63_observation_immutable')} BEFORE UPDATE OR DELETE ON ${events} FOR EACH ROW EXECUTE FUNCTION ${eventGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const configs = escape.tableName('nrj8n_semantic_event_dedup_f63'),
			keys = escape.tableName('nrj8n_dedup_identities_f63'),
			events = escape.tableName('nrj8n_dedup_observations_f63');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${configs}) OR EXISTS(SELECT 1 FROM ${keys}) OR EXISTS(SELECT 1 FROM ${events}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Dedup rollback blocked: preserve trigger admission evidence.');
		for (const t of [events, keys, configs]) await runQuery(`DROP TABLE ${t}`);
		for (const f of [
			'nrj8n_f63_observation_guard',
			'nrj8n_f63_window_guard',
			'nrj8n_f63_config_guard',
		])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
