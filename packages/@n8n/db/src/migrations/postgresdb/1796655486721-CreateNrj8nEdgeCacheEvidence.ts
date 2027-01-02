import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nEdgeCacheEvidence1796655486721 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const policies = escape.tableName('nrj8n_f21_policies'),
			runs = escape.tableName('nrj8n_perf_benchmark_runs_f21');
		await runQuery(
			`CREATE TABLE ${policies}(tenant_id TEXT NOT NULL,id UUID NOT NULL,workspace_id TEXT NOT NULL,route_ref TEXT NOT NULL,cache_backend TEXT NOT NULL CHECK(cache_backend IN('adaptive-lru','hybrid-edge','redis-cluster')),ttl_seconds INTEGER NOT NULL CHECK(ttl_seconds BETWEEN 5 AND 300),streaming_enabled BOOLEAN NOT NULL,status TEXT NOT NULL CHECK(status IN('active','bypassed','archived')),version INTEGER NOT NULL CHECK(version>0),PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,workspace_id,route_ref))`,
		);
		await runQuery(
			`CREATE TABLE ${runs}(tenant_id TEXT NOT NULL,id UUID NOT NULL,policy_id UUID NOT NULL,policy_version INTEGER NOT NULL CHECK(policy_version>0),request_digest CHAR(64) NOT NULL CHECK(request_digest~'^[a-f0-9]{64}$'),scope_binding CHAR(64) NOT NULL CHECK(scope_binding~'^[a-f0-9]{64}$'),route_revision TEXT NOT NULL CHECK(length(route_revision) BETWEEN 1 AND 160),sample_count INTEGER NOT NULL CHECK(sample_count BETWEEN 20 AND 100),baseline_json JSONB NOT NULL,optimized_json JSONB NOT NULL,baseline_p95_ms DOUBLE PRECISION NOT NULL CHECK(baseline_p95_ms>0 AND baseline_p95_ms<=600000),optimized_p95_ms DOUBLE PRECISION NOT NULL CHECK(optimized_p95_ms>0 AND optimized_p95_ms<=600000),reduction_percent DOUBLE PRECISION NOT NULL,sla_target_met BOOLEAN NOT NULL,measurement_kind TEXT NOT NULL CHECK(measurement_kind='authorized_fixture'),PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,policy_id) REFERENCES ${policies}(tenant_id,id),CHECK(jsonb_typeof(baseline_json)='array' AND jsonb_array_length(baseline_json)=sample_count),CHECK(jsonb_typeof(optimized_json)='array' AND jsonb_array_length(optimized_json)=sample_count),CHECK(sla_target_met=(reduction_percent>=40)))`,
		);
		const guard = escape.functionName('nrj8n_f21_policy_guard'),
			evidence = escape.functionName('nrj8n_f21_benchmark_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status='archived' OR NEW.version<>OLD.version+1 OR ROW(NEW.tenant_id,NEW.id,NEW.workspace_id,NEW.route_ref,NEW.cache_backend,NEW.streaming_enabled) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.workspace_id,OLD.route_ref,OLD.cache_backend,OLD.streaming_enabled) THEN RAISE EXCEPTION 'Invalid edge policy revision'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f21_policy_revision')} BEFORE UPDATE OR DELETE ON ${policies} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(`CREATE FUNCTION ${evidence}() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE base DOUBLE PRECISION;opt DOUBLE PRECISION; BEGIN
			IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'Benchmark evidence is immutable'; END IF;
			IF EXISTS(SELECT 1 FROM jsonb_array_elements(NEW.baseline_json) AS a(v) WHERE jsonb_typeof(v)<>'number' OR (v::text)::double precision<=0 OR (v::text)::double precision>600000) OR EXISTS(SELECT 1 FROM jsonb_array_elements(NEW.optimized_json) AS a(v) WHERE jsonb_typeof(v)<>'number' OR (v::text)::double precision<=0 OR (v::text)::double precision>600000) THEN RAISE EXCEPTION 'Invalid observed sample'; END IF;
			SELECT percentile_disc(0.95) WITHIN GROUP(ORDER BY v::double precision) INTO base FROM jsonb_array_elements_text(NEW.baseline_json) AS a(v);
			SELECT percentile_disc(0.95) WITHIN GROUP(ORDER BY v::double precision) INTO opt FROM jsonb_array_elements_text(NEW.optimized_json) AS a(v);
			IF base IS DISTINCT FROM NEW.baseline_p95_ms OR opt IS DISTINCT FROM NEW.optimized_p95_ms OR abs((base-opt)/base*100-NEW.reduction_percent)>0.005001 THEN RAISE EXCEPTION 'Benchmark percentile mismatch'; END IF;
			IF NOT EXISTS(SELECT 1 FROM ${policies} WHERE tenant_id=NEW.tenant_id AND id=NEW.policy_id AND version=NEW.policy_version AND status='active') THEN RAISE EXCEPTION 'Benchmark policy revision mismatch'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f21_benchmark_immutable')} BEFORE INSERT OR UPDATE OR DELETE ON ${runs} FOR EACH ROW EXECUTE FUNCTION ${evidence}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const policies = escape.tableName('nrj8n_f21_policies'),
			runs = escape.tableName('nrj8n_perf_benchmark_runs_f21');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${policies}) OR EXISTS(SELECT 1 FROM ${runs}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Edge cache rollback blocked: preserve policy and actual observations.');
		for (const t of [runs, policies]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f21_benchmark_guard', 'nrj8n_f21_policy_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
