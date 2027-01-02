import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nConsensusEvidence1796655486769 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const r = escape.tableName('nrj8n_multi_agent_consensus_f69'),
			b = escape.tableName('nrj8n_consensus_receipts_f69');
		await runQuery(`CREATE TABLE ${r}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,execution_id TEXT NOT NULL,node_id TEXT NOT NULL,
			plan_json JSONB NOT NULL CHECK(jsonb_typeof(plan_json)='object'),plan_digest CHAR(64) NOT NULL CHECK(plan_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('pending','awaiting_critics','consensus_reached','quarantined')),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			winner_json JSONB,failure_code TEXT,decision_digest CHAR(64) CHECK(decision_digest~'^[a-f0-9]{64}$'),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,id),UNIQUE(tenant_id,workflow_id,execution_id,node_id),
			CHECK((status='pending')=(decision_digest IS NULL)),CHECK((status='quarantined')=(failure_code IS NOT NULL)),
			CHECK(status NOT IN('awaiting_critics','consensus_reached') OR COALESCE(jsonb_typeof(winner_json)='object',false))
		)`);
		await runQuery(`CREATE TABLE ${b}(tenant_id TEXT NOT NULL,run_id CHAR(64) NOT NULL,agent_id TEXT NOT NULL,operation_id CHAR(64) NOT NULL CHECK(operation_id~'^[a-f0-9]{64}$'),
			receipt_digest CHAR(64) NOT NULL CHECK(receipt_digest~'^[a-f0-9]{64}$'),receipt_json JSONB NOT NULL CHECK(jsonb_typeof(receipt_json)='object'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(tenant_id,run_id,agent_id),UNIQUE(tenant_id,operation_id),
			FOREIGN KEY(tenant_id,run_id) REFERENCES ${r}(tenant_id,id),
			CHECK((receipt_json->>'tenantId'=tenant_id AND receipt_json->>'runId'=run_id AND receipt_json->>'agentId'=agent_id AND receipt_json->>'operationId'=operation_id) IS TRUE)
		)`);
		const rg = escape.functionName('nrj8n_f69_run_guard'),
			bg = escape.functionName('nrj8n_f69_receipt_guard');
		await runQuery(`CREATE FUNCTION ${rg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Consensus run history is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workflow_id,NEW.execution_id,NEW.node_id,NEW.plan_json,NEW.plan_digest,NEW.created_at) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.workflow_id,OLD.execution_id,OLD.node_id,OLD.plan_json,OLD.plan_digest,OLD.created_at) OR NEW.version<>OLD.version+1 OR OLD.status IN('consensus_reached','quarantined')
				THEN RAISE EXCEPTION 'Invalid consensus state transition'; END IF;
			IF OLD.status='pending' AND NEW.status IN('awaiting_critics','consensus_reached','quarantined') THEN RETURN NEW; END IF;
			IF OLD.status='awaiting_critics' AND NEW.status IN('consensus_reached','quarantined') AND NEW.winner_json IS NOT DISTINCT FROM OLD.winner_json THEN RETURN NEW; END IF;
			RAISE EXCEPTION 'Consensus phase or candidate changed';
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f69_run_immutable')} BEFORE UPDATE OR DELETE ON ${r} FOR EACH ROW EXECUTE FUNCTION ${rg}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${bg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Signed branch evidence is immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f69_receipt_immutable')} BEFORE UPDATE OR DELETE ON ${b} FOR EACH ROW EXECUTE FUNCTION ${bg}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const r = escape.tableName('nrj8n_multi_agent_consensus_f69'),
			b = escape.tableName('nrj8n_consensus_receipts_f69');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${r}) OR EXISTS(SELECT 1 FROM ${b}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Consensus rollback blocked: preserve run and signed branch evidence.');
		await runQuery(`DROP TABLE ${b}`);
		await runQuery(`DROP TABLE ${r}`);
		for (const f of ['nrj8n_f69_receipt_guard', 'nrj8n_f69_run_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
