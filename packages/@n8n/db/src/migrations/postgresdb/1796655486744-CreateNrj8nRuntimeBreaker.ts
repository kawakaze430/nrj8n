import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nRuntimeBreaker1796655486744 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const executions = escape.tableName('nrj8n_runaway_circuit_breakers_f44'),
			steps = escape.tableName('nrj8n_breaker_steps_f44'),
			budgets = escape.tableName('nrj8n_breaker_tenant_budget_f44');
		await runQuery(`CREATE TABLE ${budgets}(
			tenant_id TEXT NOT NULL,budget_day DATE NOT NULL,spent_micros BIGINT NOT NULL CHECK(spent_micros>=0),
			reserved_micros BIGINT NOT NULL CHECK(reserved_micros>=0),used_tokens BIGINT NOT NULL CHECK(used_tokens>=0),
			reserved_tokens BIGINT NOT NULL CHECK(reserved_tokens>=0),PRIMARY KEY(tenant_id,budget_day)
		)`);
		await runQuery(`CREATE TABLE ${executions}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('monitoring','suspend_requested','suspended')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			execution_id TEXT GENERATED ALWAYS AS (payload_json->>'executionId') STORED NOT NULL,
			started_at_ms BIGINT NOT NULL CHECK(started_at_ms>0),deadline_at_ms BIGINT NOT NULL CHECK(deadline_at_ms>started_at_ms),
			steps INTEGER NOT NULL DEFAULT 0 CHECK(steps>=0),spent_micros BIGINT NOT NULL DEFAULT 0 CHECK(spent_micros>=0),
			reserved_micros BIGINT NOT NULL DEFAULT 0 CHECK(reserved_micros>=0),used_tokens BIGINT NOT NULL DEFAULT 0 CHECK(used_tokens>=0),
			reserved_tokens BIGINT NOT NULL DEFAULT 0 CHECK(reserved_tokens>=0),
			trip_id TEXT,tripped_at_ms BIGINT,halt_reason TEXT,halt_receipt_json JSONB,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),UNIQUE(tenant_id,execution_id),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['executionId','limits','alertChannel']),
			CHECK((status='monitoring' AND trip_id IS NULL AND tripped_at_ms IS NULL AND halt_reason IS NULL AND halt_receipt_json IS NULL)
				OR(status='suspend_requested' AND trip_id IS NOT NULL AND tripped_at_ms IS NOT NULL AND halt_reason IS NOT NULL AND halt_receipt_json IS NULL)
				OR(status='suspended' AND trip_id IS NOT NULL AND tripped_at_ms IS NOT NULL AND halt_reason IS NOT NULL AND jsonb_typeof(halt_receipt_json)='object'))
		)`);
		await runQuery(`CREATE TABLE ${steps}(
			tenant_id TEXT NOT NULL,breaker_id TEXT NOT NULL,step_id TEXT NOT NULL,admission_id TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('reserved','started','settled','cancelled','overage')),
			quote_json JSONB NOT NULL,quote_digest CHAR(64) NOT NULL CHECK(quote_digest~'^[a-f0-9]{64}$'),budget_day DATE NOT NULL,
			started_at_ms BIGINT,permit_deadline_ms BIGINT,receipt_json JSONB,receipt_digest CHAR(64) CHECK(receipt_digest~'^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(tenant_id,breaker_id,step_id),UNIQUE(tenant_id,admission_id),
			FOREIGN KEY(tenant_id,breaker_id) REFERENCES ${executions}(tenant_id,id) ON DELETE RESTRICT,
			FOREIGN KEY(tenant_id,budget_day) REFERENCES ${budgets}(tenant_id,budget_day) ON DELETE RESTRICT,
			CHECK((status IN('reserved','cancelled') AND started_at_ms IS NULL AND permit_deadline_ms IS NULL AND receipt_json IS NULL AND receipt_digest IS NULL)
				OR(status='started' AND started_at_ms IS NOT NULL AND permit_deadline_ms IS NOT NULL AND permit_deadline_ms>started_at_ms AND receipt_json IS NULL AND receipt_digest IS NULL)
				OR(status IN('settled','overage') AND started_at_ms IS NOT NULL AND permit_deadline_ms IS NOT NULL AND permit_deadline_ms>started_at_ms AND receipt_json IS NOT NULL AND receipt_digest IS NOT NULL))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f44_budget_overage')} ON ${steps}(tenant_id,budget_day) WHERE status='overage'`,
		);
		const stepGuard = escape.functionName('nrj8n_f44_step_guard');
		await runQuery(`CREATE FUNCTION ${stepGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Runtime step history is immutable'; END IF;
				IF (to_jsonb(NEW)-ARRAY['status','started_at_ms','permit_deadline_ms','receipt_json','receipt_digest']) IS DISTINCT FROM
					(to_jsonb(OLD)-ARRAY['status','started_at_ms','permit_deadline_ms','receipt_json','receipt_digest']) OR
					NOT((OLD.status='reserved' AND NEW.status IN('started','cancelled')) OR(OLD.status='started' AND NEW.status IN('settled','overage')))
					OR(OLD.started_at_ms IS NOT NULL AND (NEW.started_at_ms IS DISTINCT FROM OLD.started_at_ms OR NEW.permit_deadline_ms IS DISTINCT FROM OLD.permit_deadline_ms))
				THEN RAISE EXCEPTION 'Invalid runtime step transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f44_step_immutable')} BEFORE UPDATE OR DELETE ON ${steps} FOR EACH ROW EXECUTE FUNCTION ${stepGuard}()`,
		);
		const executionGuard = escape.functionName('nrj8n_f44_execution_guard');
		await runQuery(`CREATE FUNCTION ${executionGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Runtime breaker history cannot be deleted'; END IF;
				IF NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.idempotency_key<>OLD.idempotency_key OR NEW.version<>OLD.version+1 OR
					NEW.payload_json IS DISTINCT FROM OLD.payload_json OR NEW.started_at_ms<>OLD.started_at_ms OR NEW.deadline_at_ms<>OLD.deadline_at_ms OR
					NEW.steps<OLD.steps OR NEW.spent_micros<OLD.spent_micros OR NEW.used_tokens<OLD.used_tokens OR
					(OLD.status='monitoring' AND NEW.status='suspended') OR (OLD.status='suspend_requested' AND NEW.status NOT IN('suspend_requested','suspended')) OR (OLD.status='suspended' AND NEW.status<>'suspended') OR
					(OLD.trip_id IS NOT NULL AND (NEW.trip_id IS DISTINCT FROM OLD.trip_id OR NEW.tripped_at_ms IS DISTINCT FROM OLD.tripped_at_ms OR NEW.halt_reason IS DISTINCT FROM OLD.halt_reason)) OR
					(OLD.halt_receipt_json IS NOT NULL AND NEW.halt_receipt_json IS DISTINCT FROM OLD.halt_receipt_json)
				THEN RAISE EXCEPTION 'Invalid runtime breaker transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f44_execution_transition')} BEFORE UPDATE OR DELETE ON ${executions} FOR EACH ROW EXECUTE FUNCTION ${executionGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const executions = escape.tableName('nrj8n_runaway_circuit_breakers_f44'),
			steps = escape.tableName('nrj8n_breaker_steps_f44'),
			budgets = escape.tableName('nrj8n_breaker_tenant_budget_f44');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${executions}) OR EXISTS(SELECT 1 FROM ${steps}) OR EXISTS(SELECT 1 FROM ${budgets}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Runtime breaker rollback blocked: preserve spend and execution history.');
		await runQuery(`DROP TABLE ${steps}`);
		await runQuery(`DROP TABLE ${executions}`);
		await runQuery(`DROP TABLE ${budgets}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f44_step_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f44_execution_guard')}()`);
	}
}
