import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nSandboxEvidence1796655486745 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const runs = escape.tableName('nrj8n_isolated_code_sandboxes_f45'),
			local = escape.tableName('nrj8n_f45_local_results');
		await runQuery(`CREATE TABLE ${runs}(tenant_id TEXT NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,workspace_id TEXT NOT NULL,profile JSONB NOT NULL,profile_digest CHAR(64) NOT NULL CHECK(profile_digest~'^[a-f0-9]{64}$'),operation_id CHAR(64) NOT NULL CHECK(operation_id~'^[a-f0-9]{64}$'),input_ref TEXT NOT NULL,input_digest CHAR(64) NOT NULL CHECK(input_digest~'^[a-f0-9]{64}$'),state TEXT NOT NULL CHECK(state IN('queued','terminate_requested','completed','trapped','terminated')),version INTEGER NOT NULL CHECK(version>0),receipt JSONB,signature CHAR(128) CHECK(signature~'^[a-f0-9]{128}$'),reason TEXT,PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,operation_id),
		CHECK((profile->>'tenantId'=tenant_id AND profile->>'workspaceId'=workspace_id AND profile->>'runtime' IN('wasmtime','gvisor','daytona-microvm') AND profile->>'hostFs'='denied' AND profile->>'hostNetwork'='denied' AND (profile->>'ephemeral')::boolean AND (profile->>'memoryLimitMb')::integer BETWEEN 16 AND 512 AND (profile->>'cpuQuotaMs')::integer BETWEEN 50 AND 30000 AND (profile->>'wallMs')::integer BETWEEN (profile->>'cpuQuotaMs')::integer AND 30000) IS TRUE),
		CHECK((receipt IS NULL)=(signature IS NULL)),CHECK(state NOT IN('completed','trapped') OR receipt IS NOT NULL),CHECK(state NOT IN('queued','terminate_requested') OR receipt IS NULL),CHECK(state<>'terminated' OR receipt IS NOT NULL OR reason IS NOT NULL),CHECK(receipt IS NULL OR (receipt->>'tenantId'=tenant_id AND receipt->>'workspaceId'=workspace_id AND receipt->>'bindingDigest'=profile_digest AND receipt->>'operationId'=operation_id AND receipt->>'inputDigest'=input_digest AND receipt->>'outcome'=state) IS TRUE))`);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f45_ephemeral_session')} ON ${runs} ((receipt->>'runtimeImageDigest'),(receipt->>'sessionRef')) WHERE receipt IS NOT NULL`,
		);
		await runQuery(
			`CREATE TABLE ${local}(tenant_id TEXT NOT NULL,operation_id CHAR(64) NOT NULL,profile_digest CHAR(64) NOT NULL CHECK(profile_digest~'^[a-f0-9]{64}$'),input_digest CHAR(64) NOT NULL CHECK(input_digest~'^[a-f0-9]{64}$'),state TEXT NOT NULL CHECK(state IN('running','finished')),receipt JSONB,signature CHAR(128) CHECK(signature~'^[a-f0-9]{128}$'),output_json JSONB,PRIMARY KEY(tenant_id,operation_id),FOREIGN KEY(tenant_id,operation_id) REFERENCES ${runs}(tenant_id,operation_id),CHECK((state='finished')=(receipt IS NOT NULL)),CHECK((receipt IS NULL)=(signature IS NULL)),CHECK(receipt IS NULL OR (receipt->>'tenantId'=tenant_id AND receipt->>'operationId'=operation_id AND receipt->>'bindingDigest'=profile_digest AND receipt->>'inputDigest'=input_digest AND receipt->>'evidenceKind'='wasmtime-fuel-wall-linear') IS TRUE),CHECK(output_json IS NULL OR (receipt->>'outcome'='completed' AND jsonb_typeof(output_json)='number') IS TRUE))`,
		);
		const runGuard = escape.functionName('nrj8n_f45_run_guard'),
			localGuard = escape.functionName('nrj8n_f45_local_guard');
		await runQuery(
			`CREATE FUNCTION ${runGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR OLD.state NOT IN('queued','terminate_requested') OR NEW.state='queued' OR NEW.state=OLD.state OR NEW.version<>OLD.version+1 OR (to_jsonb(NEW)-'state'-'version'-'receipt'-'signature'-'reason') IS DISTINCT FROM (to_jsonb(OLD)-'state'-'version'-'receipt'-'signature'-'reason') THEN RAISE EXCEPTION 'Sandbox execution transition or evidence immutable'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f45_run_transition')} BEFORE UPDATE OR DELETE ON ${runs} FOR EACH ROW EXECUTE FUNCTION ${runGuard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${localGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR OLD.state<>'running' OR NEW.state<>'finished' OR (to_jsonb(NEW)-'state'-'receipt'-'signature'-'output_json') IS DISTINCT FROM (to_jsonb(OLD)-'state'-'receipt'-'signature'-'output_json') THEN RAISE EXCEPTION 'Local sandbox result evidence immutable'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f45_local_transition')} BEFORE UPDATE OR DELETE ON ${local} FOR EACH ROW EXECUTE FUNCTION ${localGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const runs = escape.tableName('nrj8n_isolated_code_sandboxes_f45'),
			local = escape.tableName('nrj8n_f45_local_results');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${runs}) OR EXISTS(SELECT 1 FROM ${local}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('Sandbox rollback blocked: preserve isolated execution evidence.');
		for (const t of [local, runs]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f45_local_guard', 'nrj8n_f45_run_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
