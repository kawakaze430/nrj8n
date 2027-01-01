import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nFairScheduler1796655486772 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const pools = escape.tableName('nrj8n_fair_pools_f72'),
			tenants = escape.tableName('nrj8n_fair_tenants_f72');
		const jobs = escape.tableName('nrj8n_fair_share_queue_f72'),
			leases = escape.tableName('nrj8n_fair_leases_f72');
		await runQuery(`CREATE TABLE ${pools}(
			pool_id TEXT PRIMARY KEY,policy_json JSONB NOT NULL,queued_count INTEGER NOT NULL DEFAULT 0 CHECK(queued_count>=0),
			inflight_count INTEGER NOT NULL DEFAULT 0 CHECK(inflight_count>=0),cursor_tenant TEXT,cursor_burst INTEGER NOT NULL DEFAULT 0 CHECK(cursor_burst BETWEEN 0 AND 64),
			CHECK(jsonb_typeof(policy_json)='object' AND policy_json->>'poolId'=pool_id AND policy_json->>'lane' IN('interactive','batch'))
		)`);
		await runQuery(`CREATE TABLE ${tenants}(
			pool_id TEXT NOT NULL,tenant_id TEXT NOT NULL,policy_json JSONB NOT NULL,queued_count INTEGER NOT NULL DEFAULT 0 CHECK(queued_count>=0),
			inflight_count INTEGER NOT NULL DEFAULT 0 CHECK(inflight_count>=0),deficit INTEGER NOT NULL DEFAULT 0 CHECK(deficit BETWEEN 0 AND 4096),
			PRIMARY KEY(pool_id,tenant_id),FOREIGN KEY(pool_id) REFERENCES ${pools}(pool_id) ON DELETE RESTRICT,
			CHECK(jsonb_typeof(policy_json)='object' AND policy_json->>'tenantId'=tenant_id)
		)`);
		await runQuery(`CREATE TABLE ${jobs}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,job_id TEXT NOT NULL,execution_id TEXT NOT NULL,work_ref TEXT NOT NULL,pool_id TEXT NOT NULL,
			cost_units INTEGER NOT NULL CHECK(cost_units BETWEEN 1 AND 1000),status TEXT NOT NULL CHECK(status IN('queued','leased','started','completed','failed','cancelled')),
			queue_order BIGSERIAL NOT NULL,enqueued_at_ms BIGINT NOT NULL CHECK(enqueued_at_ms>0),started_at_ms BIGINT,completed_at_ms BIGINT,
			lease_id TEXT,lease_until_ms BIGINT,attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
			UNIQUE(tenant_id,job_id),FOREIGN KEY(pool_id,tenant_id) REFERENCES ${tenants}(pool_id,tenant_id) ON DELETE RESTRICT,
			CHECK((status IN('queued','cancelled') AND lease_id IS NULL AND lease_until_ms IS NULL AND started_at_ms IS NULL AND completed_at_ms IS NULL)
				OR(status='leased' AND lease_id IS NOT NULL AND lease_until_ms IS NOT NULL AND started_at_ms IS NULL AND completed_at_ms IS NULL)
				OR(status='started' AND lease_id IS NOT NULL AND lease_until_ms IS NOT NULL AND started_at_ms IS NOT NULL AND completed_at_ms IS NULL)
				OR(status IN('completed','failed') AND lease_id IS NOT NULL AND lease_until_ms IS NOT NULL AND started_at_ms IS NOT NULL AND completed_at_ms IS NOT NULL)),
			CHECK(started_at_ms IS NULL OR started_at_ms>=enqueued_at_ms),CHECK(completed_at_ms IS NULL OR completed_at_ms>=started_at_ms)
		)`);
		await runQuery(`CREATE TABLE ${leases}(
			lease_id TEXT PRIMARY KEY,job_id TEXT NOT NULL,worker_id TEXT NOT NULL,worker_tenant_id TEXT NOT NULL,worker_actor_id TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN('leased','expired','started','completed','failed')),expires_at_ms BIGINT NOT NULL,
			started_at_ms BIGINT,permit_digest CHAR(64) CHECK(permit_digest~'^[a-f0-9]{64}$'),receipt_json JSONB,receipt_digest CHAR(64) CHECK(receipt_digest~'^[a-f0-9]{64}$'),
			UNIQUE(job_id,lease_id),FOREIGN KEY(job_id) REFERENCES ${jobs}(id) ON DELETE RESTRICT,
			CHECK((status IN('leased','expired') AND started_at_ms IS NULL AND permit_digest IS NULL AND receipt_json IS NULL AND receipt_digest IS NULL)
				OR(status='started' AND started_at_ms IS NOT NULL AND permit_digest IS NOT NULL AND receipt_json IS NULL AND receipt_digest IS NULL)
				OR(status IN('completed','failed') AND started_at_ms IS NOT NULL AND permit_digest IS NOT NULL AND receipt_json IS NOT NULL AND receipt_digest IS NOT NULL))
		)`);
		await runQuery(
			`ALTER TABLE ${jobs} ADD CONSTRAINT nrj8n_f72_job_current_lease_fk FOREIGN KEY(id,lease_id) REFERENCES ${leases}(job_id,lease_id) DEFERRABLE INITIALLY DEFERRED`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f72_queued_head')} ON ${jobs}(pool_id,tenant_id,queue_order) WHERE status='queued'`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f72_unstarted_expiry')} ON ${jobs}(pool_id,lease_until_ms) WHERE status='leased'`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f72_queue_latency')} ON ${jobs}(pool_id,tenant_id,started_at_ms DESC) WHERE started_at_ms IS NOT NULL`,
		);
		const jobGuard = escape.functionName('nrj8n_f72_job_guard');
		await runQuery(`CREATE FUNCTION ${jobGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Fair scheduler job history cannot be deleted'; END IF;
				IF (to_jsonb(NEW)-ARRAY['status','started_at_ms','completed_at_ms','lease_id','lease_until_ms','attempts']) IS DISTINCT FROM
					(to_jsonb(OLD)-ARRAY['status','started_at_ms','completed_at_ms','lease_id','lease_until_ms','attempts']) OR
					NOT((OLD.status='queued' AND NEW.status IN('leased','cancelled')) OR(OLD.status='leased' AND NEW.status IN('queued','started')) OR
						(OLD.status='started' AND NEW.status IN('completed','failed'))) OR
					(NEW.status='leased' AND NEW.attempts<>OLD.attempts+1) OR (NEW.status<>'leased' AND NEW.attempts<>OLD.attempts)
				THEN RAISE EXCEPTION 'Invalid fair scheduler job transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f72_job_immutable')} BEFORE UPDATE OR DELETE ON ${jobs} FOR EACH ROW EXECUTE FUNCTION ${jobGuard}()`,
		);
		const leaseGuard = escape.functionName('nrj8n_f72_lease_guard');
		await runQuery(`CREATE FUNCTION ${leaseGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Fair scheduler lease history is immutable'; END IF;
				IF (to_jsonb(NEW)-ARRAY['status','started_at_ms','permit_digest','receipt_json','receipt_digest']) IS DISTINCT FROM
					(to_jsonb(OLD)-ARRAY['status','started_at_ms','permit_digest','receipt_json','receipt_digest']) OR
					NOT((OLD.status='leased' AND NEW.status IN('started','expired')) OR(OLD.status='started' AND NEW.status IN('completed','failed'))) OR
					(OLD.started_at_ms IS NOT NULL AND (NEW.started_at_ms IS DISTINCT FROM OLD.started_at_ms OR NEW.permit_digest IS DISTINCT FROM OLD.permit_digest))
				THEN RAISE EXCEPTION 'Invalid fair scheduler lease transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f72_lease_immutable')} BEFORE UPDATE OR DELETE ON ${leases} FOR EACH ROW EXECUTE FUNCTION ${leaseGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const pools = escape.tableName('nrj8n_fair_pools_f72'),
			tenants = escape.tableName('nrj8n_fair_tenants_f72'),
			jobs = escape.tableName('nrj8n_fair_share_queue_f72'),
			leases = escape.tableName('nrj8n_fair_leases_f72');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${pools}) OR EXISTS(SELECT 1 FROM ${jobs}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Fair scheduler rollback blocked: preserve job and lease history.');
		await runQuery(`ALTER TABLE ${jobs} DROP CONSTRAINT nrj8n_f72_job_current_lease_fk`);
		await runQuery(`DROP TABLE ${leases}`);
		await runQuery(`DROP TABLE ${jobs}`);
		await runQuery(`DROP TABLE ${tenants}`);
		await runQuery(`DROP TABLE ${pools}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f72_lease_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f72_job_guard')}()`);
	}
}
