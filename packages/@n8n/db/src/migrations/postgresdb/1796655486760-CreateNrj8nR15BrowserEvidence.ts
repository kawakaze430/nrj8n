import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nR15BrowserEvidence1796655486760 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const tasks = escape.tableName('nrj8n_browser_actuation_r15_f60'),
			events = escape.tableName('nrj8n_f60_events');
		await runQuery(
			`CREATE TABLE ${tasks}(tenant_id TEXT NOT NULL,id UUID NOT NULL,scope_json JSONB NOT NULL,profile_json JSONB NOT NULL,profile_digest CHAR(64) NOT NULL CHECK(profile_digest~'^[a-f0-9]{64}$'),operation_id CHAR(64) NOT NULL CHECK(operation_id~'^[a-f0-9]{64}$'),sealed_intent TEXT NOT NULL,input_digest CHAR(64) NOT NULL CHECK(input_digest~'^[a-f0-9]{64}$'),resume_ref TEXT NOT NULL,state_json JSONB NOT NULL,status TEXT NOT NULL CHECK(status IN('queued','running','paused_hitl','succeeded','failed','aborted')),version INTEGER NOT NULL CHECK(version>0),PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,operation_id),CHECK((scope_json->>'tenantId'=tenant_id AND state_json->>'status'=status AND (state_json->>'sequence')::integer=version-1) IS TRUE))`,
		);
		await runQuery(
			`CREATE TABLE ${events}(tenant_id TEXT NOT NULL,actuation_id UUID NOT NULL,sequence INTEGER NOT NULL CHECK(sequence>0),event_id UUID NOT NULL,event_digest CHAR(64) NOT NULL CHECK(event_digest~'^[a-f0-9]{64}$'),event_json JSONB NOT NULL,state_json JSONB NOT NULL,needs_sync BOOLEAN NOT NULL,native_receipt JSONB,PRIMARY KEY(tenant_id,actuation_id,sequence),UNIQUE(tenant_id,event_id),FOREIGN KEY(tenant_id,actuation_id) REFERENCES ${tasks}(tenant_id,id),CHECK((event_json->'event'->>'id'=event_id::text AND (event_json->'event'->>'sequence')::integer=sequence AND state_json->>'eventDigest'=event_digest AND (state_json->>'sequence')::integer=sequence) IS TRUE),CHECK(native_receipt IS NULL OR needs_sync))`,
		);
		const guard = escape.functionName('nrj8n_f60_task_transition'),
			eventGuard = escape.functionName('nrj8n_f60_event_immutable');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF TG_OP='DELETE' OR NEW.version<>OLD.version+1 OR (to_jsonb(NEW)-'status'-'state_json'-'version') IS DISTINCT FROM (to_jsonb(OLD)-'status'-'state_json'-'version') OR NOT ((OLD.status='queued' AND NEW.status='running') OR (OLD.status='running' AND NEW.status IN('running','paused_hitl','succeeded','failed','aborted')) OR (OLD.status='paused_hitl' AND NEW.status IN('running','failed','aborted'))) THEN RAISE EXCEPTION 'R15 state cannot be rebound or transitioned'; END IF;RETURN NEW;END;$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f60_task_transition')} BEFORE UPDATE OR DELETE ON ${tasks} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(`CREATE FUNCTION ${eventGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF TG_OP='DELETE' OR OLD.native_receipt IS NOT NULL OR NEW.native_receipt IS NULL OR NOT OLD.needs_sync OR (to_jsonb(NEW)-'native_receipt') IS DISTINCT FROM (to_jsonb(OLD)-'native_receipt') THEN RAISE EXCEPTION 'R15 event evidence is immutable'; END IF;RETURN NEW;END;$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f60_event_immutable')} BEFORE UPDATE OR DELETE ON ${events} FOR EACH ROW EXECUTE FUNCTION ${eventGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const tasks = escape.tableName('nrj8n_browser_actuation_r15_f60'),
			events = escape.tableName('nrj8n_f60_events'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${tasks}) OR EXISTS(SELECT 1 FROM ${events}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('R15 rollback refused: preserve workflow checkpoint and event evidence.');
		for (const t of [events, tasks]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f60_task_transition', 'nrj8n_f60_event_immutable'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
