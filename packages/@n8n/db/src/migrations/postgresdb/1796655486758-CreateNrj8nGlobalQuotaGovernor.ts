import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nGlobalQuotaGovernor1796655486758 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const mode = escape.tableName('nrj8n_f58_runtime_mode');
		const groups = escape.tableName('nrj8n_upstream_quota_groups_f58'),
			requests = escape.tableName('nrj8n_distributed_rate_governor_f58');
		await runQuery(
			`CREATE TABLE ${mode}(singleton INTEGER PRIMARY KEY CHECK(singleton=1),mode TEXT NOT NULL CHECK(mode IN('postgres','redis')),redis_marker CHAR(64),CHECK (((mode='postgres' AND redis_marker IS NULL) OR (mode='redis' AND redis_marker IS NOT NULL AND redis_marker~'^[a-f0-9]{64}$')) IS TRUE))`,
		);
		await runQuery(`INSERT INTO ${mode}(singleton,mode) VALUES(1,'postgres')`);
		const modeGuard = escape.functionName('nrj8n_f58_mode_guard');
		await runQuery(`CREATE FUNCTION ${modeGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.mode='redis' OR NEW.mode<>'redis' OR NEW.singleton<>1 THEN RAISE EXCEPTION 'Unsafe quota authority transition'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f58_mode_immutable')} BEFORE UPDATE OR DELETE ON ${mode} FOR EACH ROW EXECUTE FUNCTION ${modeGuard}()`,
		);
		await runQuery(`CREATE TABLE ${groups}(
			group_key CHAR(64) PRIMARY KEY CHECK(group_key~'^[a-f0-9]{64}$'),policy_revision INTEGER NOT NULL CHECK(policy_revision>0),
			policy_json JSONB NOT NULL,last_observed_ms BIGINT NOT NULL CHECK(last_observed_ms>=0),cooldown_until_ms BIGINT NOT NULL CHECK(cooldown_until_ms>=0),
			manual_hold BOOLEAN NOT NULL DEFAULT FALSE,consecutive_429 INTEGER NOT NULL DEFAULT 0 CHECK(consecutive_429>=0),
			observed_429_count BIGINT NOT NULL DEFAULT 0 CHECK(observed_429_count>=0)
		)`);
		await runQuery(`CREATE TABLE ${requests}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,actor_id TEXT NOT NULL,request_id TEXT NOT NULL,credential_ref TEXT NOT NULL,
			group_key CHAR(64) NOT NULL,upstream_target TEXT NOT NULL CHECK(upstream_target IN('stripe','salesforce','gmail','openai','custom')),
			status TEXT NOT NULL CHECK(status IN('queued','started','completed','cancelled')),priority_rank INTEGER NOT NULL CHECK(priority_rank BETWEEN 0 AND 3),
			queue_order BIGSERIAL NOT NULL,enqueued_at_ms BIGINT NOT NULL CHECK(enqueued_at_ms>0),
			admitted_at_ms BIGINT,start_by_ms BIGINT,permit_id TEXT,permit_actor_id TEXT,consumed_at_ms BIGINT,receipt_json JSONB,
			receipt_digest CHAR(64) CHECK(receipt_digest~'^[a-f0-9]{64}$'),UNIQUE(tenant_id,request_id),
			FOREIGN KEY(group_key) REFERENCES ${groups}(group_key) ON DELETE RESTRICT,
			CHECK((status IN('queued','cancelled') AND admitted_at_ms IS NULL AND start_by_ms IS NULL AND permit_id IS NULL AND permit_actor_id IS NULL AND consumed_at_ms IS NULL AND receipt_json IS NULL)
				OR(status='started' AND admitted_at_ms IS NOT NULL AND start_by_ms IS NOT NULL AND start_by_ms>admitted_at_ms AND permit_id IS NOT NULL AND permit_actor_id IS NOT NULL AND receipt_json IS NULL)
				OR(status='completed' AND admitted_at_ms IS NOT NULL AND start_by_ms IS NOT NULL AND permit_id IS NOT NULL AND permit_actor_id IS NOT NULL AND consumed_at_ms IS NOT NULL AND receipt_json IS NOT NULL AND receipt_digest IS NOT NULL)),
			CHECK(consumed_at_ms IS NULL OR consumed_at_ms BETWEEN admitted_at_ms AND start_by_ms)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f58_queue')} ON ${requests}(group_key,priority_rank,queue_order) WHERE status='queued'`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f58_window')} ON ${requests}(group_key,admitted_at_ms) WHERE admitted_at_ms IS NOT NULL`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f58_inflight')} ON ${requests}(group_key) WHERE status='started'`,
		);
		const receipts = escape.tableName('nrj8n_f58_runtime_receipts');
		await runQuery(`CREATE TABLE ${receipts}(
			mode_marker CHAR(64) NOT NULL CHECK(mode_marker~'^[a-f0-9]{64}$'),
			stream_id TEXT NOT NULL CHECK(stream_id~'^[0-9]{1,16}-[0-9]{1,16}$'),
			receipt_json JSONB NOT NULL,checksum CHAR(64) NOT NULL CHECK(checksum~'^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			PRIMARY KEY(mode_marker,stream_id),
			CHECK((jsonb_typeof(receipt_json)='object' AND receipt_json ?& ARRAY['streamId','groupDigest','permitId','kind','revision','observedAtMs','status','cooldownUntilMs']
				AND receipt_json-ARRAY['streamId','groupDigest','permitId','kind','revision','observedAtMs','status','cooldownUntilMs']='{}'::jsonb
				AND receipt_json->>'streamId'=stream_id AND receipt_json->>'groupDigest'~'^[a-f0-9]{64}$'
				AND receipt_json->>'kind' IN ('consumed','headers429','unknown','completed')) IS TRUE)
		)`);
		const receiptGuard = escape.functionName('nrj8n_f58_runtime_receipt_guard');
		await runQuery(`CREATE FUNCTION ${receiptGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'Runtime quota receipts are immutable'; END IF;
			IF NOT EXISTS(SELECT 1 FROM ${mode} WHERE singleton=1 AND mode='redis' AND redis_marker=NEW.mode_marker FOR SHARE)
			THEN RAISE EXCEPTION 'Runtime quota receipt authority mismatch'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f58_runtime_receipt_immutable')} BEFORE INSERT OR UPDATE OR DELETE ON ${receipts} FOR EACH ROW EXECUTE FUNCTION ${receiptGuard}()`,
		);

		const guard = escape.functionName('nrj8n_f58_request_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Quota request history cannot be deleted'; END IF;
				IF TG_OP='INSERT' THEN
					IF NEW.status<>'queued' OR NOT EXISTS(SELECT 1 FROM ${mode} WHERE singleton=1 AND mode='postgres' FOR SHARE) THEN RAISE EXCEPTION 'PostgreSQL quota admission is unavailable'; END IF;
					RETURN NEW;
				END IF;
				IF ((OLD.status='queued' AND NEW.status='started') OR (OLD.consumed_at_ms IS NULL AND NEW.consumed_at_ms IS NOT NULL)) AND NOT EXISTS(SELECT 1 FROM ${mode} WHERE singleton=1 AND mode='postgres' FOR SHARE) THEN RAISE EXCEPTION 'PostgreSQL quota admission is unavailable'; END IF;
				IF (to_jsonb(NEW)-ARRAY['status','admitted_at_ms','start_by_ms','permit_id','permit_actor_id','consumed_at_ms','receipt_json','receipt_digest']) IS DISTINCT FROM
					(to_jsonb(OLD)-ARRAY['status','admitted_at_ms','start_by_ms','permit_id','permit_actor_id','consumed_at_ms','receipt_json','receipt_digest']) OR
					NOT((OLD.status='queued' AND NEW.status IN('started','cancelled')) OR(OLD.status='started' AND NEW.status IN('started','completed'))) OR
					(OLD.status='started' AND (NEW.admitted_at_ms IS DISTINCT FROM OLD.admitted_at_ms OR NEW.start_by_ms IS DISTINCT FROM OLD.start_by_ms OR
					 NEW.permit_id IS DISTINCT FROM OLD.permit_id OR NEW.permit_actor_id IS DISTINCT FROM OLD.permit_actor_id OR
					 (OLD.consumed_at_ms IS NOT NULL AND NEW.consumed_at_ms IS DISTINCT FROM OLD.consumed_at_ms)))
				THEN RAISE EXCEPTION 'Invalid quota request transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f58_request_immutable')} BEFORE INSERT OR UPDATE OR DELETE ON ${requests} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const mode = escape.tableName('nrj8n_f58_runtime_mode');
		const groups = escape.tableName('nrj8n_upstream_quota_groups_f58'),
			requests = escape.tableName('nrj8n_distributed_rate_governor_f58');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${groups}) OR EXISTS(SELECT 1 FROM ${requests}) OR EXISTS(SELECT 1 FROM ${mode} WHERE mode='redis') OR EXISTS(SELECT 1 FROM ${escape.tableName('nrj8n_f58_runtime_receipts')}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Quota governor rollback blocked: preserve upstream request history.');
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_f58_runtime_receipts')}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f58_runtime_receipt_guard')}()`);
		await runQuery(`DROP TABLE ${requests}`);
		await runQuery(`DROP TABLE ${groups}`);
		await runQuery(`DROP TABLE ${mode}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f58_mode_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f58_request_guard')}()`);
	}
}
