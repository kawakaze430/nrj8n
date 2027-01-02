import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nShadowEvidence1796655486746 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const runs = escape.tableName('nrj8n_shadow_runs_f46'),
			cases = escape.tableName('nrj8n_shadow_cases_f46');
		await runQuery(`CREATE TABLE ${runs}(
			id UUID PRIMARY KEY,tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,baseline_revision TEXT NOT NULL,candidate_revision TEXT NOT NULL,
			snapshot_digest CHAR(64) NOT NULL CHECK(snapshot_digest~'^[a-f0-9]{64}$'),
			pass_threshold_bps INTEGER NOT NULL CHECK(pass_threshold_bps BETWEEN 5000 AND 10000),
			status TEXT NOT NULL CHECK(status IN('running','evaluated','promoted','rejected')),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),summary_json JSONB,promotion_digest CHAR(64) CHECK(promotion_digest~'^[a-f0-9]{64}$'),
			UNIQUE(tenant_id,id),CHECK(baseline_revision<>candidate_revision),
			CHECK((status='running' AND summary_json IS NULL AND promotion_digest IS NULL) OR
				(status IN('evaluated','rejected') AND summary_json IS NOT NULL AND promotion_digest IS NULL) OR
				(status='promoted' AND summary_json IS NOT NULL AND promotion_digest IS NOT NULL)),
			CHECK(status<>'promoted' OR (summary_json->>'promotionEligible'='true' AND (summary_json->>'externalWrites')::int=0 AND
				(summary_json->>'sampleCount')::int=1000 AND (summary_json->>'passRateBps')::int>=pass_threshold_bps) IS TRUE)
		)`);
		await runQuery(`CREATE TABLE ${cases}(
			tenant_id TEXT NOT NULL,run_id UUID NOT NULL,event_id TEXT NOT NULL,capture_json JSONB NOT NULL,
			lease_id UUID,lease_until TIMESTAMPTZ,receipt_json JSONB,receipt_signature CHAR(128) CHECK(receipt_signature~'^[a-f0-9]{128}$'),
			receipt_digest CHAR(64) CHECK(receipt_digest~'^[a-f0-9]{64}$'),
			PRIMARY KEY(tenant_id,run_id,event_id),FOREIGN KEY(tenant_id,run_id) REFERENCES ${runs}(tenant_id,id),
			CHECK(capture_json->>'eventId'=event_id AND capture_json->>'captureDigest'~'^[a-f0-9]{64}$'),
			CHECK((lease_id IS NULL)=(lease_until IS NULL)),
			CHECK((receipt_json IS NULL AND receipt_signature IS NULL AND receipt_digest IS NULL) OR
				(receipt_json IS NOT NULL AND receipt_signature IS NOT NULL AND receipt_digest IS NOT NULL AND lease_id IS NULL AND lease_until IS NULL))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f46_unmeasured')} ON ${cases}(tenant_id,run_id,event_id) WHERE receipt_json IS NULL`,
		);
		const runGuard = escape.functionName('nrj8n_f46_run_guard'),
			caseGuard = escape.functionName('nrj8n_f46_case_guard');
		await runQuery(`CREATE FUNCTION ${runGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status IN('promoted','rejected') THEN RAISE EXCEPTION 'Shadow evaluation history is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workflow_id,NEW.baseline_revision,NEW.candidate_revision,NEW.snapshot_digest,NEW.pass_threshold_bps) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.workflow_id,OLD.baseline_revision,OLD.candidate_revision,OLD.snapshot_digest,OLD.pass_threshold_bps)
				OR NEW.version<>OLD.version+1 OR NOT ((OLD.status='running' AND NEW.status='evaluated') OR
				(OLD.status='evaluated' AND NEW.status IN('promoted','rejected') AND NEW.summary_json IS NOT DISTINCT FROM OLD.summary_json))
				THEN RAISE EXCEPTION 'Invalid evaluation transition'; END IF;
			IF NEW.status='evaluated' AND (SELECT count(*) FROM ${cases} WHERE tenant_id=NEW.tenant_id AND run_id=NEW.id AND receipt_json IS NOT NULL)<>1000
				THEN RAISE EXCEPTION 'Incomplete shadow evaluation evidence'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f46_run_immutable')} BEFORE UPDATE OR DELETE ON ${runs} FOR EACH ROW EXECUTE FUNCTION ${runGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${caseGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.receipt_json IS NOT NULL THEN RAISE EXCEPTION 'Shadow case evidence is immutable'; END IF;
			IF ROW(NEW.tenant_id,NEW.run_id,NEW.event_id,NEW.capture_json) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.run_id,OLD.event_id,OLD.capture_json)
				OR (NEW.receipt_json IS NOT NULL AND (OLD.lease_id IS NULL OR OLD.lease_until<=clock_timestamp())) THEN RAISE EXCEPTION 'Invalid shadow case transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f46_case_immutable')} BEFORE UPDATE OR DELETE ON ${cases} FOR EACH ROW EXECUTE FUNCTION ${caseGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const runs = escape.tableName('nrj8n_shadow_runs_f46'),
			cases = escape.tableName('nrj8n_shadow_cases_f46');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${runs}) OR EXISTS(SELECT 1 FROM ${cases}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Shadow rollback blocked: preserve evaluation evidence.');
		await runQuery(`DROP TABLE ${cases}`);
		await runQuery(`DROP TABLE ${runs}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f46_case_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f46_run_guard')}()`);
	}
}
