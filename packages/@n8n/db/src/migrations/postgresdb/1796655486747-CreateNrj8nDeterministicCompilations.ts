import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nDeterministicCompilations1796655486747 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_deterministic_compilations_f47');
		await runQuery(`CREATE TABLE ${t}(
			id UUID PRIMARY KEY,tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,node_id TEXT NOT NULL,source_revision TEXT NOT NULL,
			snapshot_digest CHAR(64) NOT NULL CHECK(snapshot_digest~'^[a-f0-9]{64}$'),
			rule_json JSONB NOT NULL,rule_digest CHAR(64) NOT NULL CHECK(rule_digest~'^[a-f0-9]{64}$'),
			metrics_json JSONB NOT NULL,status TEXT NOT NULL CHECK(status IN('candidate','swapped','rolled-back')),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			swap_receipt CHAR(64) CHECK(swap_receipt~'^[a-f0-9]{64}$'),rollback_receipt CHAR(64) CHECK(rollback_receipt~'^[a-f0-9]{64}$'),
			CHECK((rule_json->>'kind' IN('jsonata','regex') AND jsonb_typeof(rule_json->'path')='array' AND jsonb_array_length(rule_json->'path') BETWEEN 1 AND 4 AND rule_json ? 'expression') IS TRUE),
			CHECK(((metrics_json->>'sampleCount')::int=500 AND (metrics_json->>'parityBps')::int BETWEEN 0 AND 10000 AND metrics_json->>'evidenceDigest'~'^[a-f0-9]{64}$') IS TRUE),
			CHECK((status='candidate' AND swap_receipt IS NULL AND rollback_receipt IS NULL) OR
				(status='swapped' AND swap_receipt IS NOT NULL AND rollback_receipt IS NULL) OR
				(status='rolled-back' AND swap_receipt IS NOT NULL AND rollback_receipt IS NOT NULL)),
			CHECK(status='candidate' OR (metrics_json->>'eligible'='true' AND (metrics_json->>'parityBps')::int>=9900 AND (metrics_json->>'costReductionBps')::int>=7000) IS TRUE)
		)`);
		const guard = escape.functionName('nrj8n_f47_compiler_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status='rolled-back' THEN RAISE EXCEPTION 'Compiler evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workflow_id,NEW.node_id,NEW.source_revision,NEW.snapshot_digest,NEW.rule_json,NEW.rule_digest,NEW.metrics_json) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.workflow_id,OLD.node_id,OLD.source_revision,OLD.snapshot_digest,OLD.rule_json,OLD.rule_digest,OLD.metrics_json)
				OR NEW.version<>OLD.version+1 OR NOT ((OLD.status='candidate' AND NEW.status='swapped') OR
				(OLD.status='swapped' AND NEW.status='rolled-back' AND NEW.swap_receipt IS NOT DISTINCT FROM OLD.swap_receipt))
				THEN RAISE EXCEPTION 'Invalid compilation transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f47_compiler_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_deterministic_compilations_f47'),
			r = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) AS has_data`,
			);
		if (!Object.is(r[0]?.has_data, false))
			throw new Error('Compiler rollback blocked: preserve parity and swap evidence.');
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f47_compiler_guard')}()`);
	}
}
