import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nAgentEvidence1796655486735 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const runs = escape.tableName('nrj8n_autonomous_agent_runs_f35'),
			steps = escape.tableName('nrj8n_f35_steps');
		await runQuery(`CREATE TABLE ${runs}(tenant_id TEXT NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,workspace_id TEXT NOT NULL,profile_json JSONB NOT NULL,profile_digest CHAR(64) NOT NULL CHECK(profile_digest~'^[a-f0-9]{64}$'),max_steps INTEGER NOT NULL CHECK(max_steps BETWEEN 1 AND 25),max_budget_micros INTEGER NOT NULL CHECK(max_budget_micros BETWEEN 1 AND 50000000),spent_micros INTEGER NOT NULL CHECK(spent_micros>=0),reserved_micros INTEGER NOT NULL CHECK(reserved_micros>=0),state TEXT NOT NULL CHECK(state IN('planning','running','waiting_approval','halt_requested','completed','halted')),version INTEGER NOT NULL CHECK(version>0),plan_json JSONB,plan_digest CHAR(64) CHECK(plan_digest~'^[a-f0-9]{64}$'),plan_signature CHAR(128) CHECK(plan_signature~'^[a-f0-9]{128}$'),halt_reason TEXT,PRIMARY KEY(tenant_id,id),
			CHECK(spent_micros+reserved_micros<=max_budget_micros),CHECK((profile_json->>'tenantId'=tenant_id AND profile_json->>'actorId'=actor_id AND profile_json->>'workspaceId'=workspace_id) IS TRUE),
			CHECK((plan_json IS NULL)=(plan_digest IS NULL) AND (plan_json IS NULL)=(plan_signature IS NULL)),CHECK(state<>'planning' OR plan_json IS NULL),CHECK(state NOT IN('running','waiting_approval','completed') OR plan_json IS NOT NULL),CHECK(state NOT IN('completed','halted') OR reserved_micros=0),CHECK((state='halted')=(halt_reason IS NOT NULL)))`);
		await runQuery(
			`CREATE TABLE ${steps}(tenant_id TEXT NOT NULL,run_id UUID NOT NULL,step_id TEXT NOT NULL,step_json JSONB NOT NULL,order_index INTEGER NOT NULL CHECK(order_index BETWEEN 0 AND 24),cap_micros INTEGER NOT NULL CHECK(cap_micros BETWEEN 0 AND 50000000),state TEXT NOT NULL CHECK(state IN('pending','queued','completed','failed','cancelled')),binding CHAR(64) CHECK(binding~'^[a-f0-9]{64}$'),operation_id CHAR(64) CHECK(operation_id~'^[a-f0-9]{64}$'),approval_digest CHAR(64) CHECK(approval_digest~'^[a-f0-9]{64}$'),receipt_json JSONB,receipt_signature CHAR(128) CHECK(receipt_signature~'^[a-f0-9]{128}$'),PRIMARY KEY(tenant_id,run_id,step_id),UNIQUE(tenant_id,run_id,order_index),UNIQUE(operation_id),FOREIGN KEY(tenant_id,run_id) REFERENCES ${runs}(tenant_id,id),CHECK((step_json->>'id'=step_id AND (step_json->>'order')::integer=order_index AND (step_json->>'capMicros')::integer=cap_micros) IS TRUE),CHECK((binding IS NULL)=(operation_id IS NULL)),CHECK(binding IS NOT NULL OR approval_digest IS NULL),CHECK((state IN('completed','failed'))=(receipt_json IS NOT NULL)),CHECK((receipt_json IS NULL)=(receipt_signature IS NULL)),CHECK(receipt_json IS NULL OR (receipt_json->>'binding'=binding AND receipt_json->>'operationId'=operation_id AND receipt_json->>'stepId'=step_id AND receipt_json->>'outcome'=state AND (receipt_json->>'costMicros')::integer BETWEEN 0 AND cap_micros) IS TRUE))`,
		);
		const runGuard = escape.functionName('nrj8n_f35_run_guard'),
			stepGuard = escape.functionName('nrj8n_f35_step_guard');
		await runQuery(`CREATE FUNCTION ${runGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.state IN('completed','halted') OR NEW.version<>OLD.version+1 OR NEW.spent_micros<OLD.spent_micros OR ROW(NEW.tenant_id,NEW.id,NEW.actor_id,NEW.workspace_id,NEW.profile_json,NEW.profile_digest,NEW.max_steps,NEW.max_budget_micros) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.actor_id,OLD.workspace_id,OLD.profile_json,OLD.profile_digest,OLD.max_steps,OLD.max_budget_micros) OR OLD.plan_json IS NOT NULL AND ROW(NEW.plan_json,NEW.plan_digest,NEW.plan_signature) IS DISTINCT FROM ROW(OLD.plan_json,OLD.plan_digest,OLD.plan_signature) THEN RAISE EXCEPTION 'Agent run evidence immutable'; END IF;
			IF NOT ((OLD.state='planning' AND NEW.state IN('running','halted','halt_requested')) OR (OLD.state='running' AND NEW.state IN('running','waiting_approval','completed','halted','halt_requested')) OR (OLD.state='waiting_approval' AND NEW.state IN('running','waiting_approval','completed','halted','halt_requested')) OR (OLD.state='halt_requested' AND NEW.state='halted')) THEN RAISE EXCEPTION 'Agent run transition denied'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f35_run_transition')} BEFORE UPDATE OR DELETE ON ${runs} FOR EACH ROW EXECUTE FUNCTION ${runGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${stepGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.state IN('completed','failed','cancelled') OR ROW(NEW.tenant_id,NEW.run_id,NEW.step_id,NEW.step_json,NEW.order_index,NEW.cap_micros) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.run_id,OLD.step_id,OLD.step_json,OLD.order_index,OLD.cap_micros) OR OLD.operation_id IS NOT NULL AND ROW(NEW.binding,NEW.operation_id,NEW.approval_digest) IS DISTINCT FROM ROW(OLD.binding,OLD.operation_id,OLD.approval_digest) THEN RAISE EXCEPTION 'Agent step evidence immutable'; END IF;
			IF NOT ((OLD.state='pending' AND NEW.state='queued') OR (OLD.state='queued' AND NEW.state='queued' AND OLD.operation_id IS NULL AND NEW.operation_id IS NOT NULL) OR (OLD.state='queued' AND NEW.state IN('completed','failed','cancelled'))) THEN RAISE EXCEPTION 'Agent step transition denied'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f35_step_transition')} BEFORE UPDATE OR DELETE ON ${steps} FOR EACH ROW EXECUTE FUNCTION ${stepGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const runs = escape.tableName('nrj8n_autonomous_agent_runs_f35'),
			steps = escape.tableName('nrj8n_f35_steps');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${runs}) OR EXISTS(SELECT 1 FROM ${steps}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error(
				'Agent rollback blocked: preserve hard budget and signed execution evidence.',
			);
		for (const t of [steps, runs]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f35_step_guard', 'nrj8n_f35_run_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
