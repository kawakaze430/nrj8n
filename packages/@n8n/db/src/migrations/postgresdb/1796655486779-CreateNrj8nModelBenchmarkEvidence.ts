import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nModelBenchmarkEvidence1796655486779 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const strategies = escape.tableName('nrj8n_open_weight_ai_f79');
		const evidence = escape.tableName('nrj8n_model_benchmarks_f79');
		await runQuery(`CREATE TABLE ${strategies}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('benchmarking','qualified','rejected','promotion_requested','archived')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['config','approval','benchmarkDigest','benchmarkObservedAtMs','metrics']),
			CHECK(status NOT IN('qualified','promotion_requested') OR(payload_json->>'benchmarkDigest'~'^[a-f0-9]{64}$' AND payload_json->'metrics'->'accepted'='true'::jsonb)),
			CHECK(status<>'benchmarking' OR (payload_json->'metrics'='null'::jsonb AND payload_json->'benchmarkDigest'='null'::jsonb))
		)`);
		await runQuery(`CREATE TABLE ${evidence}(
			tenant_id TEXT NOT NULL,strategy_id TEXT NOT NULL,receipt_id TEXT NOT NULL,evidence_digest CHAR(64) NOT NULL CHECK(evidence_digest~'^[a-f0-9]{64}$'),
			evidence_json JSONB NOT NULL CHECK(jsonb_typeof(evidence_json)='array'),signer_key_id TEXT NOT NULL,signature_hex CHAR(128) NOT NULL CHECK(signature_hex~'^[a-f0-9]{128}$'),
			metrics_json JSONB NOT NULL CHECK(jsonb_typeof(metrics_json)='object'),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,strategy_id,receipt_id),UNIQUE(tenant_id,strategy_id,evidence_digest),
			FOREIGN KEY(tenant_id,strategy_id) REFERENCES ${strategies}(tenant_id,id) ON DELETE RESTRICT
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f79_strategy_recent')} ON ${strategies}(tenant_id,updated_at DESC)`,
		);
		const evidenceGuard = escape.functionName('nrj8n_f79_benchmark_immutable');
		await runQuery(`CREATE FUNCTION ${evidenceGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'Signed benchmark evidence is immutable'; END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f79_benchmark_guard')} BEFORE UPDATE OR DELETE ON ${evidence}
			FOR EACH ROW EXECUTE FUNCTION ${evidenceGuard}()`);
		const strategyGuard = escape.functionName('nrj8n_f79_strategy_guard');
		await runQuery(`CREATE FUNCTION ${strategyGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Strategy history cannot be deleted'; END IF;
				IF OLD.status IN('archived','promotion_requested') OR NEW.version<>OLD.version+1 OR NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id
					OR NEW.idempotency_key<>OLD.idempotency_key OR NEW.payload_json->'config' IS DISTINCT FROM OLD.payload_json->'config'
				THEN RAISE EXCEPTION 'Invalid strategy transition'; END IF;
				IF NEW.status IN('qualified','rejected','promotion_requested') AND NOT EXISTS(
					SELECT 1 FROM ${evidence} e WHERE e.tenant_id=NEW.tenant_id AND e.strategy_id=NEW.id
					AND e.evidence_digest=NEW.payload_json->>'benchmarkDigest' AND e.metrics_json=NEW.payload_json->'metrics')
				THEN RAISE EXCEPTION 'Strategy requires stored matching signed evidence'; END IF;
				IF NEW.status='promotion_requested' AND OLD.status<>'qualified' THEN RAISE EXCEPTION 'Promotion requires qualified benchmark'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f79_strategy_transition')} BEFORE UPDATE OR DELETE ON ${strategies}
			FOR EACH ROW EXECUTE FUNCTION ${strategyGuard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const strategies = escape.tableName('nrj8n_open_weight_ai_f79'),
			evidence = escape.tableName('nrj8n_model_benchmarks_f79');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${strategies}) OR EXISTS(SELECT 1 FROM ${evidence}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Model benchmark rollback blocked: preserve measured evidence.');
		await runQuery(`DROP TABLE ${evidence}`);
		await runQuery(`DROP TABLE ${strategies}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f79_benchmark_immutable')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f79_strategy_guard')}()`);
	}
}
