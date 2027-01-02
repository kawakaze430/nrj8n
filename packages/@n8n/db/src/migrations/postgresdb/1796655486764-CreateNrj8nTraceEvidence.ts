import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nTraceEvidence1796655486764 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const snapshots = escape.tableName('nrj8n_otel_cost_attribution_f64'),
			heads = escape.tableName('nrj8n_trace_heads_f64');
		await runQuery(`CREATE TABLE ${snapshots}(
			id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,trace_id CHAR(32) NOT NULL CHECK(trace_id~'^[a-f0-9]{32}$' AND trace_id<>'00000000000000000000000000000000'),
			execution_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			payload_json JSONB NOT NULL,trace_digest CHAR(64) NOT NULL CHECK(trace_digest~'^[a-f0-9]{64}$'),signer_id TEXT NOT NULL,signature_hex CHAR(128) NOT NULL CHECK(signature_hex~'^[a-f0-9]{128}$'),
			status TEXT NOT NULL CHECK(status IN('pending','exported_r07','archived')),receipt_json JSONB,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,trace_id,execution_id,revision),
			UNIQUE(tenant_id,trace_id,execution_id,revision,id),
			CHECK((payload_json->>'traceDigest'=trace_digest AND payload_json->'batch'->>'tenantId'=tenant_id AND payload_json->'batch'->>'traceId'=trace_id AND
				payload_json->'batch'->>'executionId'=execution_id AND (payload_json->'batch'->>'revision')::integer=revision AND
				(payload_json->'metrics'->>'continuityBasisPoints')::int BETWEEN 0 AND 10000 AND
				(payload_json->'metrics'->>'connectedSpanCount')::int<=(payload_json->'metrics'->>'expectedSpanCount')::int) IS TRUE),
			CHECK(((status='pending' AND receipt_json IS NULL) OR
				(status IN('exported_r07','archived') AND jsonb_typeof(receipt_json)='object' AND
					receipt_json->>'tenantId'=tenant_id AND receipt_json->>'traceId'=trace_id AND receipt_json->>'traceDigest'=trace_digest AND
					(receipt_json->>'revision')::int=revision AND (receipt_json->>'accepted')::boolean)) IS TRUE)
		)`);
		await runQuery(`CREATE TABLE ${heads}(
			tenant_id TEXT NOT NULL,trace_id CHAR(32) NOT NULL,execution_id TEXT NOT NULL,last_revision INTEGER NOT NULL CHECK(last_revision>=0),
			last_id CHAR(64),PRIMARY KEY(tenant_id,trace_id,execution_id),
			FOREIGN KEY(tenant_id,trace_id,execution_id,last_revision,last_id) REFERENCES ${snapshots}(tenant_id,trace_id,execution_id,revision,id),
			CHECK((last_revision=0)=(last_id IS NULL))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f64_tenant_recent')} ON ${snapshots}(tenant_id,created_at DESC)`,
		);
		const guard = escape.functionName('nrj8n_f64_trace_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Trace evidence is immutable'; END IF;
			IF NEW.version<>OLD.version+1 OR
				(to_jsonb(NEW)-ARRAY['status','version','receipt_json','updated_at']) IS DISTINCT FROM
				(to_jsonb(OLD)-ARRAY['status','version','receipt_json','updated_at']) OR
				(OLD.status='pending' AND NEW.status<>'exported_r07') OR
				(OLD.status='exported_r07' AND (NEW.status<>'archived' OR NEW.receipt_json IS DISTINCT FROM OLD.receipt_json)) OR
				OLD.status='archived' THEN RAISE EXCEPTION 'Invalid trace evidence status transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f64_trace_immutable')} BEFORE UPDATE OR DELETE ON ${snapshots} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const snapshots = escape.tableName('nrj8n_otel_cost_attribution_f64'),
			heads = escape.tableName('nrj8n_trace_heads_f64');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${snapshots}) OR EXISTS(SELECT 1 FROM ${heads}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Trace rollback blocked: preserve evidence.');
		await runQuery(`DROP TABLE ${heads}`);
		await runQuery(`DROP TABLE ${snapshots}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f64_trace_guard')}()`);
	}
}
