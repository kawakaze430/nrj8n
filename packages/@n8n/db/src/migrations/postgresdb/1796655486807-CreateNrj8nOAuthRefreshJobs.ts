import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nOAuthRefreshJobs1796655486807 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_f07_oauth_jobs');
		await runQuery(`CREATE TABLE ${table} (
			id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, actor_id TEXT NOT NULL, credential_id TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','denied','unknown')),
			version INTEGER NOT NULL CHECK (version > 0),
			lease_until BIGINT, expires_at BIGINT,
			audit_checksum CHAR(64) NOT NULL CHECK (audit_checksum ~ '^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			UNIQUE(id,tenant_id,actor_id,credential_id),
			CHECK ((status='running')=(lease_until IS NOT NULL)),
			CHECK (expires_at IS NULL OR (status='succeeded' AND expires_at>0))
		)`);
		await runQuery(`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f07_one_active_oauth')}
			ON ${table}(tenant_id,credential_id) WHERE status IN ('queued','running','unknown')`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f07_oauth_due')} ON ${table}(status,created_at,id)`,
		);
		const receipt = escape.tableName('nrj8n_f07_oauth_receipts'),
			backoff = escape.tableName('nrj8n_f07_oauth_backoff');
		await runQuery(`CREATE TABLE ${receipt}(
			job_id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,actor_id TEXT NOT NULL,credential_id TEXT NOT NULL,
			expires_at BIGINT CHECK(expires_at>0),mode TEXT NOT NULL CHECK(mode IN ('stored','observed')),
			receipt_checksum CHAR(64) NOT NULL CHECK(receipt_checksum~'^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			FOREIGN KEY(job_id,tenant_id,actor_id,credential_id) REFERENCES ${table}(id,tenant_id,actor_id,credential_id) ON DELETE RESTRICT
		)`);
		const immutable = escape.functionName('nrj8n_f07_oauth_receipt_immutable');
		await runQuery(`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'Native OAuth receipts are immutable'; END IF;
			IF NOT EXISTS(SELECT 1 FROM ${table} j WHERE j.id=NEW.job_id AND j.tenant_id=NEW.tenant_id AND j.actor_id=NEW.actor_id AND j.credential_id=NEW.credential_id AND j.status='running' AND j.lease_until>EXTRACT(EPOCH FROM clock_timestamp())*1000)
			THEN RAISE EXCEPTION 'Native OAuth receipt requires active exact lease'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f07_oauth_receipt_guard')} BEFORE INSERT OR UPDATE OR DELETE ON ${receipt} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
		);
		await runQuery(`CREATE TABLE ${backoff}(
			job_id TEXT PRIMARY KEY REFERENCES ${table}(id) ON DELETE RESTRICT,
			attempts INTEGER NOT NULL CHECK(attempts>0),available_at TIMESTAMPTZ NOT NULL
		)`);
		const circuits = escape.tableName('nrj8n_f07_oauth_circuits');
		const admissions = escape.tableName('nrj8n_f07_oauth_admissions');
		await runQuery(`CREATE TABLE ${circuits}(
			tenant_id TEXT NOT NULL,target_digest CHAR(64) NOT NULL CHECK(target_digest~'^[a-f0-9]{64}$'),
			state TEXT NOT NULL DEFAULT 'closed' CHECK(state IN ('closed','open','half-open')),
			generation BIGINT NOT NULL DEFAULT 1 CHECK(generation>0 AND generation<=9007199254740991),
			failures INTEGER NOT NULL DEFAULT 0 CHECK(failures BETWEEN 0 AND 1000),
			open_until BIGINT CHECK(open_until>0),probe_job_id TEXT REFERENCES ${table}(id) ON DELETE RESTRICT,
			probe_until BIGINT CHECK(probe_until>0),updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			PRIMARY KEY(tenant_id,target_digest),
			CHECK((state='closed' AND open_until IS NULL AND probe_job_id IS NULL AND probe_until IS NULL) OR
				(state='open' AND open_until IS NOT NULL AND probe_job_id IS NULL AND probe_until IS NULL) OR
				(state='half-open' AND open_until IS NULL AND probe_job_id IS NOT NULL AND probe_until IS NOT NULL))
		)`);
		await runQuery(`CREATE TABLE ${admissions}(
			job_id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,actor_id TEXT NOT NULL,credential_id TEXT NOT NULL,
			target_digest CHAR(64) NOT NULL CHECK(target_digest~'^[a-f0-9]{64}$'),
			endpoint_digest CHAR(64) NOT NULL CHECK(endpoint_digest~'^[a-f0-9]{64}$'),
			generation BIGINT NOT NULL CHECK(generation>0 AND generation<=9007199254740991),probe BOOLEAN NOT NULL,
			outcome TEXT CHECK(outcome IN ('success','target-failure','neutral')),
			observed_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			CHECK((outcome IS NULL)=(observed_at IS NULL)),
			FOREIGN KEY(job_id,tenant_id,actor_id,credential_id) REFERENCES ${table}(id,tenant_id,actor_id,credential_id) ON DELETE RESTRICT,
			FOREIGN KEY(tenant_id,target_digest) REFERENCES ${circuits}(tenant_id,target_digest) ON DELETE RESTRICT
		)`);
		const circuitGuard = escape.functionName('nrj8n_f07_admission_guard');
		await runQuery(`CREATE FUNCTION ${circuitGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'OAuth circuit admission evidence is immutable'; END IF;
			IF TG_OP='INSERT' THEN
				IF NEW.outcome IS NOT NULL OR NOT EXISTS(
					SELECT 1 FROM ${table} j JOIN ${circuits} c ON c.tenant_id=j.tenant_id AND c.target_digest=NEW.target_digest
					WHERE j.id=NEW.job_id AND j.tenant_id=NEW.tenant_id AND j.actor_id=NEW.actor_id AND j.credential_id=NEW.credential_id
					AND j.status='running' AND j.lease_until>EXTRACT(EPOCH FROM clock_timestamp())*1000
					AND c.generation=NEW.generation AND ((c.state='closed' AND NOT NEW.probe) OR
						(c.state='half-open' AND NEW.probe AND c.probe_job_id=NEW.job_id AND c.probe_until>EXTRACT(EPOCH FROM clock_timestamp())*1000))
				) THEN RAISE EXCEPTION 'OAuth circuit admission requires exact active lease'; END IF;
				RETURN NEW;
			END IF;
			IF OLD.outcome IS NOT NULL OR NEW.outcome IS NULL OR
				(to_jsonb(OLD)-ARRAY['outcome','observed_at']) IS DISTINCT FROM (to_jsonb(NEW)-ARRAY['outcome','observed_at'])
			THEN RAISE EXCEPTION 'OAuth circuit admission evidence is immutable'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f07_admission_immutable')}
			BEFORE INSERT OR UPDATE OR DELETE ON ${admissions} FOR EACH ROW EXECUTE FUNCTION ${circuitGuard}()`);
		const guard = escape.functionName('nrj8n_f07_oauth_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'OAuth job evidence cannot be deleted'; END IF;
				IF NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.actor_id<>OLD.actor_id
					OR NEW.credential_id<>OLD.credential_id OR NEW.created_at<>OLD.created_at OR NEW.version<>OLD.version+1
					OR NOT ((OLD.status='queued' AND NEW.status IN ('running','denied'))
					OR (OLD.status='running' AND NEW.status IN ('succeeded','denied','unknown'))
					OR (OLD.status='unknown' AND NEW.status='succeeded' AND EXISTS(SELECT 1 FROM ${receipt} r WHERE r.job_id=OLD.id AND r.tenant_id=OLD.tenant_id AND r.actor_id=OLD.actor_id AND r.credential_id=OLD.credential_id AND r.expires_at IS NOT DISTINCT FROM NEW.expires_at)))
				THEN RAISE EXCEPTION 'Invalid OAuth job transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f07_oauth_guard_trigger')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_f07_oauth_jobs');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('OAuth rollback blocked: preserve refresh evidence.');
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_f07_oauth_admissions')}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f07_admission_guard')}()`);
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_f07_oauth_circuits')}`);
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_f07_oauth_backoff')}`);
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_f07_oauth_receipts')}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f07_oauth_receipt_immutable')}()`);
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f07_oauth_guard')}()`);
	}
}
