import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nVerifiedSynth1796655486759 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_verified_dag_synth_f59');
		await runQuery(`CREATE TABLE ${t}(
			id UUID PRIMARY KEY,tenant_id TEXT NOT NULL,workspace_id TEXT NOT NULL,prepared_json JSONB NOT NULL,
			status TEXT NOT NULL CHECK(status IN('pending_generation','compiled','verified','failed','instantiated','archived')),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),graph_json JSONB,graph_digest CHAR(64) CHECK(graph_digest~'^[a-f0-9]{64}$'),
			generation_digest CHAR(64) CHECK(generation_digest~'^[a-f0-9]{64}$'),generation_json JSONB,generation_signature CHAR(128) CHECK(generation_signature~'^[a-f0-9]{128}$'),
			sandbox_json JSONB,sandbox_signature CHAR(128) CHECK(sandbox_signature~'^[a-f0-9]{128}$'),
			failure_reason TEXT CHECK(failure_reason IN('graph_invalid','policy_denied','sandbox_failed')),workflow_id TEXT,
			CHECK((prepared_json->>'tenantId'=tenant_id AND prepared_json->>'workspaceId'=workspace_id AND prepared_json->>'inputDigest'~'^[a-f0-9]{64}$' AND prepared_json->>'sampleDigest'~'^[a-f0-9]{64}$') IS TRUE),
			CHECK((graph_json IS NULL)=(graph_digest IS NULL)),
			CHECK((generation_json IS NULL)=(generation_signature IS NULL) AND (generation_json IS NULL)=(generation_digest IS NULL)),
			CHECK((sandbox_json IS NULL)=(sandbox_signature IS NULL)),
			CHECK(status<>'pending_generation' OR (graph_json IS NULL AND generation_json IS NULL AND sandbox_json IS NULL AND failure_reason IS NULL AND workflow_id IS NULL)),
			CHECK(status<>'compiled' OR (graph_json IS NOT NULL AND generation_json IS NOT NULL AND sandbox_json IS NULL AND failure_reason IS NULL)),
			CHECK(status NOT IN('verified','instantiated') OR (graph_json IS NOT NULL AND generation_json IS NOT NULL AND sandbox_json IS NOT NULL AND failure_reason IS NULL AND
				(sandbox_json->>'externalWrites')::int=0 AND sandbox_json->>'networkDisabled'='true' AND sandbox_json->>'liveCredentialsDisabled'='true') IS TRUE),
			CHECK(status<>'failed' OR (generation_json IS NOT NULL AND failure_reason IS NOT NULL)),
			CHECK(status<>'instantiated' OR workflow_id IS NOT NULL)
		)`);
		const guard = escape.functionName('nrj8n_f59_synth_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status='archived' THEN RAISE EXCEPTION 'Synthesis evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workspace_id,NEW.prepared_json) IS DISTINCT FROM ROW(OLD.id,OLD.tenant_id,OLD.workspace_id,OLD.prepared_json)
				OR NEW.version<>OLD.version+1
				OR (OLD.generation_json IS NOT NULL AND ROW(NEW.generation_json,NEW.generation_signature,NEW.generation_digest,NEW.graph_json,NEW.graph_digest) IS DISTINCT FROM ROW(OLD.generation_json,OLD.generation_signature,OLD.generation_digest,OLD.graph_json,OLD.graph_digest))
				OR (OLD.sandbox_json IS NOT NULL AND ROW(NEW.sandbox_json,NEW.sandbox_signature) IS DISTINCT FROM ROW(OLD.sandbox_json,OLD.sandbox_signature))
				OR (OLD.failure_reason IS NOT NULL AND NEW.failure_reason IS DISTINCT FROM OLD.failure_reason)
				OR (NEW.status='archived' AND NEW.workflow_id IS DISTINCT FROM OLD.workflow_id)
				OR NOT ((OLD.status='pending_generation' AND NEW.status IN('compiled','failed')) OR
					(OLD.status='compiled' AND NEW.status IN('verified','failed')) OR (OLD.status='verified' AND NEW.status='instantiated') OR NEW.status='archived')
				THEN RAISE EXCEPTION 'Invalid synthesis transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f59_synth_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_verified_dag_synth_f59'),
			r = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) AS has_data`,
			);
		if (!Object.is(r[0]?.has_data, false))
			throw Error('Synthesis rollback blocked: retain model and sandbox evidence.');
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f59_synth_guard')}()`);
	}
}
