import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nAiRouteBudget1796655486710 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const routes = escape.tableName('nrj8n_ai_routing_traces_f10'),
			budgets = escape.tableName('nrj8n_ai_daily_budget_f10');
		await runQuery(`CREATE TABLE ${budgets}(
			tenant_id TEXT NOT NULL,budget_day DATE NOT NULL,spent_micros BIGINT NOT NULL CHECK(spent_micros>=0),
			reserved_micros BIGINT NOT NULL CHECK(reserved_micros>=0),limit_micros BIGINT NOT NULL CHECK(limit_micros>=0),
			PRIMARY KEY(tenant_id,budget_day)
		)`);
		await runQuery(`CREATE TABLE ${routes}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL
				CHECK(status IN('queued','blocked_dlp','no_route','blocked_budget','completed','blocked_output','review_required','expired','cancelled')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			lease_id TEXT,lease_until TIMESTAMPTZ,dispatched_at TIMESTAMPTZ,
			UNIQUE(tenant_id,idempotency_key),CHECK((lease_id IS NULL)=(lease_until IS NULL)),
			CHECK(status='queued' OR lease_id IS NULL),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['workflowId','requestedBy','limits','inputGuard','outputGuard','quote','budgetDay','reservedMicros','receipt','receiptDigest','reason'] AND
				NOT(payload_json ?| ARRAY['prompt','promptDigest','redactedPromptPreview','rawOutput','outputText']) AND
				(payload_json->>'reservedMicros')::bigint BETWEEN 0 AND 100000000),
			CHECK(status<>'queued' OR (jsonb_typeof(payload_json->'quote')='object' AND payload_json->'inputGuard'->>'status'='ready')),
			CHECK(status<>'completed' OR (dispatched_at IS NOT NULL AND payload_json->'outputGuard'->>'status'='ready' AND jsonb_typeof(payload_json->'receipt')='object'
				AND payload_json->'receipt'->'overBudget'='false'::jsonb AND (payload_json->>'reservedMicros')::bigint=0)),
			CHECK(status NOT IN('blocked_output','review_required') OR (dispatched_at IS NOT NULL AND jsonb_typeof(payload_json->'receipt')='object')),
			CHECK(status IN('queued','review_required') OR (payload_json->>'reservedMicros')::bigint=0)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f10_route_recent')} ON ${routes}(tenant_id,updated_at DESC)`,
		);
		const guard = escape.functionName('nrj8n_f10_route_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'AI route history cannot be deleted'; END IF;
				IF OLD.status<>'queued' OR NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.idempotency_key<>OLD.idempotency_key OR
					(OLD.dispatched_at IS NOT NULL AND NEW.dispatched_at IS DISTINCT FROM OLD.dispatched_at) OR
					(NEW.payload_json-ARRAY['reservedMicros','outputGuard','receipt','receiptDigest','reason']) IS DISTINCT FROM
					(OLD.payload_json-ARRAY['reservedMicros','outputGuard','receipt','receiptDigest','reason'])
				THEN RAISE EXCEPTION 'Invalid AI route transition'; END IF;
				IF NEW.status=OLD.status THEN
					IF NEW.version<>OLD.version OR NEW.payload_json IS DISTINCT FROM OLD.payload_json THEN RAISE EXCEPTION 'Lease update cannot change AI route payload'; END IF;
				ELSIF NEW.version<>OLD.version+1 THEN RAISE EXCEPTION 'AI route version must advance'; END IF;
				IF NEW.status IN('cancelled','expired','blocked_dlp') AND OLD.dispatched_at IS NOT NULL THEN RAISE EXCEPTION 'Dispatched route requires receipt reconciliation'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f10_route_transition')} BEFORE UPDATE OR DELETE ON ${routes}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const routes = escape.tableName('nrj8n_ai_routing_traces_f10'),
			budgets = escape.tableName('nrj8n_ai_daily_budget_f10');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${routes}) OR EXISTS(SELECT 1 FROM ${budgets}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('AI routing rollback blocked: preserve spend and receipt history.');
		await runQuery(`DROP TABLE ${routes}`);
		await runQuery(`DROP TABLE ${budgets}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f10_route_guard')}()`);
	}
}
