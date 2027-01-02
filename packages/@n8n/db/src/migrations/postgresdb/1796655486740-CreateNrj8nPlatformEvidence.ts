import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nPlatformEvidence1796655486740 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const bindings = escape.tableName('nrj8n_platform_integration_bindings_f40'),
			receipts = escape.tableName('nrj8n_f40_probe_receipts'),
			invocations = escape.tableName('nrj8n_f40_invocations');
		await runQuery(`CREATE TABLE ${bindings}(tenant_id TEXT NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,workspace_id TEXT NOT NULL,profile_ref TEXT NOT NULL,plan_json JSONB NOT NULL,plan_digest CHAR(64) NOT NULL CHECK(plan_digest~'^[a-f0-9]{64}$'),authorization_json JSONB NOT NULL,authorization_signature CHAR(128) NOT NULL CHECK(authorization_signature~'^[a-f0-9]{128}$'),authorization_digest CHAR(64) NOT NULL CHECK(authorization_digest~'^[a-f0-9]{64}$'),binding_status TEXT NOT NULL CHECK(binding_status IN('bound','standalone-local-fallback','blocked','detached')),traceparent TEXT NOT NULL,expires_at_ms BIGINT NOT NULL CHECK(expires_at_ms>0),local_ready BOOLEAN NOT NULL,probe_elapsed_ms DOUBLE PRECISION NOT NULL CHECK(probe_elapsed_ms>=0 AND probe_elapsed_ms<=10000),missing_json JSONB NOT NULL,version INTEGER NOT NULL CHECK(version>0),PRIMARY KEY(tenant_id,id),
		CHECK((authorization_json->>'tenantId'=tenant_id AND authorization_json->>'actorId'=actor_id AND authorization_json->>'workspaceId'=workspace_id AND authorization_json->>'action'='bootstrap' AND expires_at_ms<=(authorization_json->>'expiresAtMs')::bigint AND jsonb_array_length(plan_json)=8 AND jsonb_array_length(missing_json) BETWEEN 0 AND 8) IS TRUE),
		CHECK(binding_status<>'bound' OR (local_ready AND jsonb_array_length(missing_json)=0)),CHECK(binding_status<>'standalone-local-fallback' OR local_ready),CHECK(binding_status<>'blocked' OR NOT local_ready))`);
		await runQuery(
			`CREATE TABLE ${receipts}(tenant_id TEXT NOT NULL,binding_id UUID NOT NULL,repo TEXT NOT NULL CHECK(repo IN('R03','R07','R08','R11','R15','R25','R38','R40')),receipt_json JSONB NOT NULL,signature CHAR(128) NOT NULL CHECK(signature~'^[a-f0-9]{128}$'),digest CHAR(64) NOT NULL CHECK(digest~'^[a-f0-9]{64}$'),PRIMARY KEY(tenant_id,binding_id,repo),FOREIGN KEY(tenant_id,binding_id) REFERENCES ${bindings}(tenant_id,id),CHECK((receipt_json->>'tenantId'=tenant_id AND receipt_json->>'repo'=repo AND receipt_json->>'status' IN('available','unavailable')) IS TRUE))`,
		);
		await runQuery(`CREATE TABLE ${invocations}(tenant_id TEXT NOT NULL,id UUID NOT NULL,workspace_id TEXT NOT NULL,binding_id UUID NOT NULL,operation_id CHAR(64) NOT NULL CHECK(operation_id~'^[a-f0-9]{64}$'),request_digest CHAR(64) NOT NULL CHECK(request_digest~'^[a-f0-9]{64}$'),traceparent TEXT NOT NULL,request_json JSONB NOT NULL,grant_ref TEXT NOT NULL,authorization_json JSONB NOT NULL,authorization_signature CHAR(128) NOT NULL CHECK(authorization_signature~'^[a-f0-9]{128}$'),authorization_digest CHAR(64) NOT NULL CHECK(authorization_digest~'^[a-f0-9]{64}$'),expires_at_ms BIGINT NOT NULL CHECK(expires_at_ms>0),plan_digest CHAR(64) NOT NULL CHECK(plan_digest~'^[a-f0-9]{64}$'),status TEXT NOT NULL CHECK(status IN('queued','accepted','cancelled')),receipt_json JSONB,receipt_signature CHAR(128) CHECK(receipt_signature~'^[a-f0-9]{128}$'),PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,operation_id),FOREIGN KEY(tenant_id,binding_id) REFERENCES ${bindings}(tenant_id,id),
		CHECK((request_json->>'bindingId'=binding_id::text AND request_json->>'traceparent'=traceparent AND authorization_json->>'tenantId'=tenant_id AND authorization_json->>'workspaceId'=workspace_id AND authorization_json->>'action'='invoke' AND authorization_json->>'requestDigest'=request_digest AND authorization_json->>'grantRef'=grant_ref AND expires_at_ms<=(authorization_json->>'expiresAtMs')::bigint) IS TRUE),
		CHECK((status='accepted')=(receipt_json IS NOT NULL)),CHECK((receipt_json IS NULL)=(receipt_signature IS NULL)),CHECK(receipt_json IS NULL OR (receipt_json->>'tenantId'=tenant_id AND receipt_json->>'workspaceId'=workspace_id AND receipt_json->>'bindingId'=binding_id::text AND receipt_json->>'operationId'=operation_id AND receipt_json->>'requestDigest'=request_digest AND receipt_json->>'traceparent'=traceparent) IS TRUE))`);
		const bindingGuard = escape.functionName('nrj8n_f40_binding_guard'),
			proofGuard = escape.functionName('nrj8n_f40_probe_guard'),
			invocationGuard = escape.functionName('nrj8n_f40_invocation_guard');
		await runQuery(
			`CREATE FUNCTION ${bindingGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR OLD.binding_status='detached' OR NEW.binding_status<>'detached' OR NEW.version<>OLD.version+1 OR (to_jsonb(NEW)-'binding_status'-'version') IS DISTINCT FROM (to_jsonb(OLD)-'binding_status'-'version') THEN RAISE EXCEPTION 'Platform binding evidence immutable'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f40_binding_transition')} BEFORE UPDATE OR DELETE ON ${bindings} FOR EACH ROW EXECUTE FUNCTION ${bindingGuard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${proofGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Platform signed probe evidence immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f40_probe_immutable')} BEFORE UPDATE OR DELETE ON ${receipts} FOR EACH ROW EXECUTE FUNCTION ${proofGuard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${invocationGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR OLD.status<>'queued' OR NEW.status NOT IN('accepted','cancelled') OR (to_jsonb(NEW)-'status'-'receipt_json'-'receipt_signature') IS DISTINCT FROM (to_jsonb(OLD)-'status'-'receipt_json'-'receipt_signature') THEN RAISE EXCEPTION 'Platform invocation evidence immutable'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f40_invocation_transition')} BEFORE UPDATE OR DELETE ON ${invocations} FOR EACH ROW EXECUTE FUNCTION ${invocationGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const bindings = escape.tableName('nrj8n_platform_integration_bindings_f40'),
			receipts = escape.tableName('nrj8n_f40_probe_receipts'),
			invocations = escape.tableName('nrj8n_f40_invocations');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${bindings}) OR EXISTS(SELECT 1 FROM ${receipts}) OR EXISTS(SELECT 1 FROM ${invocations}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('Platform rollback blocked: preserve signed integration and dispatch evidence.');
		for (const table of [invocations, receipts, bindings]) await runQuery(`DROP TABLE ${table}`);
		for (const name of [
			'nrj8n_f40_invocation_guard',
			'nrj8n_f40_probe_guard',
			'nrj8n_f40_binding_guard',
		])
			await runQuery(`DROP FUNCTION ${escape.functionName(name)}()`);
	}
}
