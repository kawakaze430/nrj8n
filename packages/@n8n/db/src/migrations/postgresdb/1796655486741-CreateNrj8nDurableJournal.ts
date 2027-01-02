import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nDurableJournal1796655486741 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const r = escape.tableName('nrj8n_execution_journal_f41'),
			s = escape.tableName('nrj8n_execution_steps_f41'),
			e = escape.tableName('nrj8n_execution_journal_events_f41');
		await runQuery(`CREATE TABLE ${r}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,execution_id TEXT NOT NULL,plan_json JSONB NOT NULL CHECK(jsonb_typeof(plan_json)='object'),
			plan_digest CHAR(64) NOT NULL CHECK(plan_digest~'^[a-f0-9]{64}$'),sequence INTEGER NOT NULL CHECK(sequence>=0),tail_hash CHAR(64) NOT NULL CHECK(tail_hash~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('running','paused_hitl','completed','failed')),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,id),UNIQUE(tenant_id,workflow_id,execution_id))`);
		await runQuery(`CREATE TABLE ${s}(tenant_id TEXT NOT NULL,run_id CHAR(64) NOT NULL,step_id TEXT NOT NULL,operation_id CHAR(64) NOT NULL CHECK(operation_id~'^[a-f0-9]{64}$'),
			input_ref TEXT NOT NULL,input_digest CHAR(64) NOT NULL CHECK(input_digest~'^[a-f0-9]{64}$'),state TEXT NOT NULL CHECK(state IN('reserved','completed','failed')),
			output_ref TEXT,output_digest CHAR(64) CHECK(output_digest~'^[a-f0-9]{64}$'),receipt_json JSONB,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,run_id,step_id),UNIQUE(tenant_id,operation_id),FOREIGN KEY(tenant_id,run_id) REFERENCES ${r}(tenant_id,id),
			CHECK((state='reserved' AND output_ref IS NULL AND output_digest IS NULL AND receipt_json IS NULL) OR
				(state='completed' AND output_ref IS NOT NULL AND output_digest IS NOT NULL AND jsonb_typeof(receipt_json)='object') OR
				(state='failed' AND output_ref IS NULL AND output_digest IS NULL AND jsonb_typeof(receipt_json)='object')),
			CHECK(receipt_json IS NULL OR (receipt_json->>'tenantId'=tenant_id AND receipt_json->>'runId'=run_id AND receipt_json->>'stepId'=step_id AND receipt_json->>'operationId'=operation_id AND receipt_json->>'inputDigest'=input_digest) IS TRUE)
		)`);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f41_one_reserved_step')} ON ${s}(tenant_id,run_id) WHERE state='reserved'`,
		);
		await runQuery(`CREATE TABLE ${e}(tenant_id TEXT NOT NULL,run_id CHAR(64) NOT NULL,sequence INTEGER NOT NULL CHECK(sequence>0),
			prev_hash CHAR(64) NOT NULL CHECK(prev_hash~'^[a-f0-9]{64}$'),event_hash CHAR(64) NOT NULL CHECK(event_hash~'^[a-f0-9]{64}$'),
			kind TEXT NOT NULL CHECK(kind IN('execution_created','step_reserved','step_completed','step_failed','execution_completed')),step_id TEXT,data_json JSONB NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(tenant_id,run_id,sequence),FOREIGN KEY(tenant_id,run_id) REFERENCES ${r}(tenant_id,id),
			CHECK((kind IN('step_reserved','step_completed','step_failed'))=(step_id IS NOT NULL)))`);
		const rg = escape.functionName('nrj8n_f41_head_guard'),
			sg = escape.functionName('nrj8n_f41_step_guard'),
			eg = escape.functionName('nrj8n_f41_event_guard');
		await runQuery(`CREATE FUNCTION ${rg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Durable execution history is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workflow_id,NEW.execution_id,NEW.plan_json,NEW.plan_digest,NEW.created_at) IS DISTINCT FROM ROW(OLD.id,OLD.tenant_id,OLD.workflow_id,OLD.execution_id,OLD.plan_json,OLD.plan_digest,OLD.created_at)
				OR OLD.status IN('completed','failed') OR NEW.sequence<>OLD.sequence+1 OR NOT EXISTS(SELECT 1 FROM ${e} j WHERE j.tenant_id=NEW.tenant_id AND j.run_id=NEW.id AND j.sequence=NEW.sequence AND j.prev_hash=OLD.tail_hash AND j.event_hash=NEW.tail_hash)
				THEN RAISE EXCEPTION 'Invalid journal head transition'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f41_head_immutable')} BEFORE UPDATE OR DELETE ON ${r} FOR EACH ROW EXECUTE FUNCTION ${rg}()`,
		);
		await runQuery(`CREATE FUNCTION ${sg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Step checkpoint is immutable'; END IF;
			IF ROW(NEW.tenant_id,NEW.run_id,NEW.step_id,NEW.operation_id,NEW.input_ref,NEW.input_digest,NEW.created_at) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.run_id,OLD.step_id,OLD.operation_id,OLD.input_ref,OLD.input_digest,OLD.created_at)
				OR OLD.state<>'reserved' OR NEW.state NOT IN('completed','failed') THEN RAISE EXCEPTION 'Invalid step checkpoint transition'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f41_step_immutable')} BEFORE UPDATE OR DELETE ON ${s} FOR EACH ROW EXECUTE FUNCTION ${sg}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${eg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Journal event is append-only'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f41_event_immutable')} BEFORE UPDATE OR DELETE ON ${e} FOR EACH ROW EXECUTE FUNCTION ${eg}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const r = escape.tableName('nrj8n_execution_journal_f41'),
			s = escape.tableName('nrj8n_execution_steps_f41'),
			e = escape.tableName('nrj8n_execution_journal_events_f41');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${r}) OR EXISTS(SELECT 1 FROM ${s}) OR EXISTS(SELECT 1 FROM ${e}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Durable rollback blocked: preserve journal, reserved effects and receipts.');
		for (const t of [e, s, r]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f41_event_guard', 'nrj8n_f41_step_guard', 'nrj8n_f41_head_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
