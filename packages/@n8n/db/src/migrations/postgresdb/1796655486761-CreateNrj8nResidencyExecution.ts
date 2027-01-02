import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nResidencyExecution1796655486761 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const pins = escape.tableName('nrj8n_residency_policies_f61'),
			runs = escape.tableName('nrj8n_residency_executions_f61');
		await runQuery(`CREATE TABLE ${pins}(
			tenant_id TEXT NOT NULL,workspace_id TEXT NOT NULL,region TEXT NOT NULL CHECK(region IN('us','eu','in')),
			policy_generation INTEGER NOT NULL CHECK(policy_generation>0),policy_revision TEXT NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),status TEXT NOT NULL CHECK(status IN('active','archived')),
			PRIMARY KEY(tenant_id,workspace_id)
		)`);
		await runQuery(`CREATE TABLE ${runs}(
			id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,workspace_id TEXT NOT NULL,execution_id TEXT NOT NULL,workflow_id TEXT NOT NULL,
			region TEXT NOT NULL CHECK(region IN('us','eu','in')),policy_generation INTEGER NOT NULL CHECK(policy_generation>0),
			placement_json JSONB NOT NULL,placement_digest CHAR(64) NOT NULL CHECK(placement_digest~'^[a-f0-9]{64}$'),
			input_ref TEXT NOT NULL,input_digest CHAR(64) NOT NULL CHECK(input_digest~'^[a-f0-9]{64}$'),queue_name TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN('reserved','running','audited','breach','unverified')),worker_id TEXT,
			audit_json JSONB,audit_signature CHAR(128) CHECK(audit_signature~'^[a-f0-9]{128}$'),
			observed_bytes BIGINT CHECK(observed_bytes>=0),cross_border_bytes BIGINT CHECK(cross_border_bytes>=0),unknown_bytes BIGINT CHECK(unknown_bytes>=0),
			UNIQUE(tenant_id,workspace_id,execution_id),FOREIGN KEY(tenant_id,workspace_id) REFERENCES ${pins}(tenant_id,workspace_id),
			CHECK((placement_json->>'tenantId'=tenant_id AND placement_json->>'workspaceId'=workspace_id AND placement_json->>'region'=region AND placement_json->>'workerRegion'=region
				AND placement_json->>'journalRegion'=region AND placement_json->>'temporaryRegion'=region AND placement_json->>'kmsRegion'=region AND placement_json->>'queueRegion'=region
				AND placement_json->>'networkPolicy'='deny-cross-region') IS TRUE),
			CHECK(queue_name~('^nrj8n[.]residency[.]'||region||'[.][a-f0-9]{32}$')),
			CHECK((status='reserved' AND worker_id IS NULL) OR (status<>'reserved' AND worker_id IS NOT NULL)),
			CHECK((status IN('reserved','running') AND audit_json IS NULL AND audit_signature IS NULL AND observed_bytes IS NULL AND cross_border_bytes IS NULL AND unknown_bytes IS NULL) OR
				(status IN('audited','breach','unverified') AND audit_json IS NOT NULL AND audit_signature IS NOT NULL AND observed_bytes IS NOT NULL AND cross_border_bytes IS NOT NULL AND unknown_bytes IS NOT NULL)),
			CHECK(audit_json IS NULL OR (audit_json->>'tenantId'=tenant_id AND audit_json->>'workspaceId'=workspace_id AND audit_json->>'executionId'=execution_id AND audit_json->>'region'=region AND
				(audit_json->>'policyGeneration')::int=policy_generation AND audit_json->>'placementDigest'=placement_digest AND audit_json->>'finished'='true' AND
				(audit_json->>'observedBytes')::bigint=observed_bytes AND (audit_json->'bytesByRegion'->>'unknown')::bigint=unknown_bytes AND
				(audit_json->'bytesByRegion'->>'us')::bigint+(audit_json->'bytesByRegion'->>'eu')::bigint+(audit_json->'bytesByRegion'->>'in')::bigint+unknown_bytes=observed_bytes AND
				observed_bytes-unknown_bytes-(audit_json->'bytesByRegion'->>region)::bigint=cross_border_bytes) IS TRUE),
			CHECK(status<>'audited' OR (cross_border_bytes=0 AND unknown_bytes=0 AND audit_json->>'completeCoverage'='true') IS TRUE),
			CHECK(status<>'breach' OR cross_border_bytes>0),
			CHECK(status<>'unverified' OR (cross_border_bytes=0 AND (unknown_bytes>0 OR audit_json->>'completeCoverage'='false')) IS TRUE)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f61_active_runs')} ON ${runs}(tenant_id,workspace_id) WHERE status IN('reserved','running')`,
		);
		const pinGuard = escape.functionName('nrj8n_f61_pin_guard'),
			runGuard = escape.functionName('nrj8n_f61_run_guard');
		await runQuery(`CREATE FUNCTION ${pinGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status='archived' THEN RAISE EXCEPTION 'Residency policy history is immutable'; END IF;
			IF ROW(NEW.tenant_id,NEW.workspace_id,NEW.region) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.workspace_id,OLD.region) OR NEW.version<>OLD.version+1
				OR EXISTS(SELECT 1 FROM ${runs} WHERE tenant_id=OLD.tenant_id AND workspace_id=OLD.workspace_id AND status IN('reserved','running'))
				OR (NEW.status='active' AND NEW.policy_generation<=OLD.policy_generation) OR (NEW.status='archived' AND ROW(NEW.policy_generation,NEW.policy_revision) IS DISTINCT FROM ROW(OLD.policy_generation,OLD.policy_revision))
				THEN RAISE EXCEPTION 'Invalid residency policy transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f61_pin_immutable')} BEFORE UPDATE OR DELETE ON ${pins} FOR EACH ROW EXECUTE FUNCTION ${pinGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${runGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status IN('audited','breach','unverified') THEN RAISE EXCEPTION 'Residency execution evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workspace_id,NEW.execution_id,NEW.workflow_id,NEW.region,NEW.policy_generation,NEW.placement_json,NEW.placement_digest,NEW.input_ref,NEW.input_digest,NEW.queue_name) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.workspace_id,OLD.execution_id,OLD.workflow_id,OLD.region,OLD.policy_generation,OLD.placement_json,OLD.placement_digest,OLD.input_ref,OLD.input_digest,OLD.queue_name)
				OR NOT ((OLD.status='reserved' AND NEW.status='running') OR (OLD.status='running' AND NEW.status IN('audited','breach','unverified') AND NEW.worker_id=OLD.worker_id))
				THEN RAISE EXCEPTION 'Invalid regional execution transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f61_run_immutable')} BEFORE UPDATE OR DELETE ON ${runs} FOR EACH ROW EXECUTE FUNCTION ${runGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const pins = escape.tableName('nrj8n_residency_policies_f61'),
			runs = escape.tableName('nrj8n_residency_executions_f61');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${pins}) OR EXISTS(SELECT 1 FROM ${runs}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('Residency rollback blocked: preserve execution and egress evidence.');
		await runQuery(`DROP TABLE ${runs}`);
		await runQuery(`DROP TABLE ${pins}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f61_run_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f61_pin_guard')}()`);
	}
}
