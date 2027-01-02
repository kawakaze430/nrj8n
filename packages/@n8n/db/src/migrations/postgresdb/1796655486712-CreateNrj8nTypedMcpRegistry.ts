import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nTypedMcpRegistry1796655486712 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const c = escape.tableName('nrj8n_mcp_tool_contracts_f12'),
			i = escape.tableName('nrj8n_mcp_tool_invocations_f12');
		await runQuery(`CREATE TABLE ${c}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,tool_name TEXT NOT NULL,schema_version TEXT NOT NULL,
			contract_json JSONB NOT NULL CHECK(jsonb_typeof(contract_json)='object'),contract_digest CHAR(64) NOT NULL CHECK(contract_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('local_pending','active','revoked')),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),registry_receipt TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),UNIQUE(tenant_id,id),UNIQUE(tenant_id,tool_name,schema_version),
			CHECK(status<>'active' OR registry_receipt IS NOT NULL),CHECK(status<>'local_pending' OR registry_receipt IS NULL))`);
		await runQuery(`CREATE TABLE ${i}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,actor_id TEXT NOT NULL,contract_id CHAR(64) NOT NULL,
			input_ref TEXT NOT NULL,input_digest CHAR(64) NOT NULL CHECK(input_digest~'^[a-f0-9]{64}$'),capability_ref TEXT NOT NULL,approval_id TEXT,
			status TEXT NOT NULL CHECK(status IN('pending','completed')),receipt_json JSONB,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			FOREIGN KEY(tenant_id,contract_id) REFERENCES ${c}(tenant_id,id),
			CHECK((status='pending' AND receipt_json IS NULL) OR(status='completed' AND jsonb_typeof(receipt_json)='object')),
			CHECK(receipt_json IS NULL OR (receipt_json->>'tenantId'=tenant_id AND receipt_json->>'invocationId'=id AND receipt_json->>'inputDigest'=input_digest) IS TRUE))`);
		const cg = escape.functionName('nrj8n_f12_contract_guard'),
			ig = escape.functionName('nrj8n_f12_invocation_guard');
		await runQuery(`CREATE FUNCTION ${cg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'MCP contract history immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.tool_name,NEW.schema_version,NEW.contract_json,NEW.contract_digest,NEW.created_at) IS DISTINCT FROM ROW(OLD.id,OLD.tenant_id,OLD.tool_name,OLD.schema_version,OLD.contract_json,OLD.contract_digest,OLD.created_at)
				OR OLD.status='revoked' OR NEW.version<>OLD.version+1 OR (OLD.registry_receipt IS NOT NULL AND NEW.registry_receipt IS DISTINCT FROM OLD.registry_receipt) THEN RAISE EXCEPTION 'Invalid MCP contract transition'; END IF;
			IF (OLD.status='local_pending' AND NEW.status IN('active','revoked')) OR (OLD.status='active' AND NEW.status='revoked') THEN RETURN NEW; END IF;
			RAISE EXCEPTION 'Invalid MCP registry state'; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f12_contract_immutable')} BEFORE UPDATE OR DELETE ON ${c} FOR EACH ROW EXECUTE FUNCTION ${cg}()`,
		);
		await runQuery(`CREATE FUNCTION ${ig}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'MCP invocation immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.actor_id,NEW.contract_id,NEW.input_ref,NEW.input_digest,NEW.capability_ref,NEW.approval_id,NEW.created_at) IS DISTINCT FROM ROW(OLD.id,OLD.tenant_id,OLD.actor_id,OLD.contract_id,OLD.input_ref,OLD.input_digest,OLD.capability_ref,OLD.approval_id,OLD.created_at)
				OR OLD.status<>'pending' OR NEW.status<>'completed' THEN RAISE EXCEPTION 'Invalid invocation checkpoint'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f12_invocation_immutable')} BEFORE UPDATE OR DELETE ON ${i} FOR EACH ROW EXECUTE FUNCTION ${ig}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const c = escape.tableName('nrj8n_mcp_tool_contracts_f12'),
			i = escape.tableName('nrj8n_mcp_tool_invocations_f12');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${c}) OR EXISTS(SELECT 1 FROM ${i}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('MCP rollback blocked: preserve contract and invocation evidence.');
		await runQuery(`DROP TABLE ${i}`);
		await runQuery(`DROP TABLE ${c}`);
		for (const f of ['nrj8n_f12_invocation_guard', 'nrj8n_f12_contract_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
