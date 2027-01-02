import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nEmbeddedCustomerCapabilities1796655486755 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const reg = escape.tableName('nrj8n_embedded_ipaas_sdks_f55'),
			sessions = escape.tableName('nrj8n_f55_sessions'),
			oauth = escape.tableName('nrj8n_f55_oauth_states'),
			connections = escape.tableName('nrj8n_f55_connections'),
			quota = escape.tableName('nrj8n_f55_monthly_quota'),
			invocations = escape.tableName('nrj8n_f55_invocations');
		await runQuery(
			`CREATE TABLE ${reg}(tenant_id TEXT NOT NULL,id UUID NOT NULL,workspace_id TEXT NOT NULL,customer_id TEXT NOT NULL,host_app TEXT NOT NULL CHECK(host_app IN('r26_twenty','r21_chatwoot','r22_formbricks','isv_custom')),profile_ref TEXT NOT NULL,brand_name TEXT NOT NULL,allowed_origins JSONB NOT NULL CHECK(jsonb_typeof(allowed_origins)='array'),allowed_scopes JSONB NOT NULL CHECK(jsonb_typeof(allowed_scopes)='array'),monthly_quota BIGINT NOT NULL CHECK(monthly_quota BETWEEN 1 AND 10000000),status TEXT NOT NULL CHECK(status IN('active','suspended','revoked')),version INTEGER NOT NULL CHECK(version>0),created_by TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,workspace_id,customer_id,host_app))`,
		);
		await runQuery(
			`CREATE TABLE ${sessions}(tenant_id TEXT NOT NULL,registration_id UUID NOT NULL,jti UUID NOT NULL,actor_id TEXT NOT NULL,origin TEXT NOT NULL,scope_digest CHAR(64) NOT NULL CHECK(scope_digest~'^[a-f0-9]{64}$'),issued_at TIMESTAMPTZ NOT NULL,expires_at TIMESTAMPTZ NOT NULL,revoked_at TIMESTAMPTZ,PRIMARY KEY(tenant_id,registration_id,jti),FOREIGN KEY(tenant_id,registration_id) REFERENCES ${reg}(tenant_id,id),CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '5 minutes'))`,
		);
		await runQuery(
			`CREATE TABLE ${oauth}(tenant_id TEXT NOT NULL,registration_id UUID NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,session_jti UUID NOT NULL,provider_ref TEXT NOT NULL,origin TEXT NOT NULL,state_digest CHAR(64) NOT NULL CHECK(state_digest~'^[a-f0-9]{64}$'),pkce_verifier_sealed TEXT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,status TEXT NOT NULL CHECK(status IN('pending','exchanging','connected','failed')),lease_id UUID,connection_id UUID,version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),PRIMARY KEY(tenant_id,registration_id,id),UNIQUE(state_digest),FOREIGN KEY(tenant_id,registration_id,session_jti) REFERENCES ${sessions}(tenant_id,registration_id,jti),CHECK((status='exchanging')=(lease_id IS NOT NULL)),CHECK((status='connected')=(connection_id IS NOT NULL)))`,
		);
		await runQuery(
			`CREATE TABLE ${connections}(tenant_id TEXT NOT NULL,registration_id UUID NOT NULL,id UUID NOT NULL,provider_ref TEXT NOT NULL,credential_ref TEXT NOT NULL,account_ref TEXT NOT NULL,created_by TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('active','revoked')),version INTEGER NOT NULL CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,registration_id,id),UNIQUE(tenant_id,credential_ref),FOREIGN KEY(tenant_id,registration_id) REFERENCES ${reg}(tenant_id,id))`,
		);
		await runQuery(
			`ALTER TABLE ${oauth} ADD FOREIGN KEY(tenant_id,registration_id,connection_id) REFERENCES ${connections}(tenant_id,registration_id,id)`,
		);
		await runQuery(
			`CREATE TABLE ${quota}(tenant_id TEXT NOT NULL,registration_id UUID NOT NULL,month_start DATE NOT NULL,quota BIGINT NOT NULL CHECK(quota BETWEEN 1 AND 10000000),reserved BIGINT NOT NULL DEFAULT 0 CHECK(reserved>=0 AND reserved<=quota),PRIMARY KEY(tenant_id,registration_id,month_start),FOREIGN KEY(tenant_id,registration_id) REFERENCES ${reg}(tenant_id,id),CHECK(EXTRACT(DAY FROM month_start)=1))`,
		);
		await runQuery(
			`CREATE TABLE ${invocations}(tenant_id TEXT NOT NULL,registration_id UUID NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,session_jti UUID NOT NULL,month_start DATE NOT NULL,operation_ref CHAR(64) NOT NULL CHECK(operation_ref~'^[a-f0-9]{64}$'),compile_id TEXT NOT NULL,connections_json JSONB NOT NULL CHECK(jsonb_typeof(connections_json)='array'),compiler_digest CHAR(64) NOT NULL CHECK(compiler_digest~'^[a-f0-9]{64}$'),cost BIGINT NOT NULL CHECK(cost>0),status TEXT NOT NULL CHECK(status IN('queued','accepted','failed')),receipt_json JSONB,version INTEGER NOT NULL CHECK(version>0),PRIMARY KEY(tenant_id,registration_id,id),UNIQUE(tenant_id,registration_id,operation_ref),FOREIGN KEY(tenant_id,registration_id,session_jti) REFERENCES ${sessions}(tenant_id,registration_id,jti),FOREIGN KEY(tenant_id,registration_id,month_start) REFERENCES ${quota}(tenant_id,registration_id,month_start),CHECK((status='accepted')=(receipt_json IS NOT NULL)))`,
		);
		const guard = escape.functionName('nrj8n_f55_immutable_scope');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Embedded scope evidence cannot be deleted'; END IF;
			IF (to_jsonb(NEW)-'status'-'version'-'receipt_json'-'lease_id'-'connection_id'-'pkce_verifier_sealed'-'revoked_at') IS DISTINCT FROM (to_jsonb(OLD)-'status'-'version'-'receipt_json'-'lease_id'-'connection_id'-'pkce_verifier_sealed'-'revoked_at') THEN RAISE EXCEPTION 'Embedded identity or evidence mutation denied'; END IF;
			IF (to_jsonb(OLD)->>'status') IN ('revoked','accepted','connected','failed') AND to_jsonb(OLD) IS DISTINCT FROM to_jsonb(NEW) THEN RAISE EXCEPTION 'Embedded terminal state is immutable'; END IF;
			IF TG_ARGV[0]='oauth' AND NOT ((to_jsonb(OLD)->>'status'='pending' AND to_jsonb(NEW)->>'status'='exchanging') OR (to_jsonb(OLD)->>'status'='exchanging' AND to_jsonb(NEW)->>'status' IN ('connected','failed'))) THEN RAISE EXCEPTION 'OAuth state transition denied'; END IF;
			IF TG_ARGV[0]='invocation' AND NOT (to_jsonb(OLD)->>'status'='queued' AND to_jsonb(NEW)->>'status' IN ('accepted','failed')) THEN RAISE EXCEPTION 'Invocation transition denied'; END IF;
			IF TG_ARGV[0]='connection' AND NOT (to_jsonb(OLD)->>'status'='active' AND to_jsonb(NEW)->>'status'='revoked') THEN RAISE EXCEPTION 'Connection transition denied'; END IF;
			IF to_jsonb(OLD)->>'revoked_at' IS NOT NULL AND (to_jsonb(OLD)->>'revoked_at') IS DISTINCT FROM (to_jsonb(NEW)->>'revoked_at') THEN RAISE EXCEPTION 'Embedded session cannot be restored'; END IF;
			IF to_jsonb(OLD)->>'version' IS NOT NULL AND (to_jsonb(NEW)->>'version')::integer<>(to_jsonb(OLD)->>'version')::integer+1 THEN RAISE EXCEPTION 'Embedded version conflict'; END IF;
			RETURN NEW; END; $$`);
		const quotaGuard = escape.functionName('nrj8n_f55_quota_guard');
		await runQuery(
			`CREATE FUNCTION ${quotaGuard}() RETURNS trigger LANGUAGE plpgsql AS $nrj8n_f55_quota$ BEGIN IF TG_OP='DELETE' OR NEW.reserved<OLD.reserved OR (to_jsonb(NEW)-'reserved') IS DISTINCT FROM (to_jsonb(OLD)-'reserved') THEN RAISE EXCEPTION 'Monthly quota cannot be replenished or rebound'; END IF; RETURN NEW; END; $nrj8n_f55_quota$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f55_quota_guard')} BEFORE UPDATE OR DELETE ON ${quota} FOR EACH ROW EXECUTE FUNCTION ${quotaGuard}()`,
		);
		for (const [name, table] of [
			['registration', reg],
			['session', sessions],
			['oauth', oauth],
			['connection', connections],
			['invocation', invocations],
		])
			await runQuery(
				`CREATE TRIGGER ${escape.triggerName('nrj8n_f55_' + name + '_guard')} BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}('${name}')`,
			);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const tables = [
			'nrj8n_f55_invocations',
			'nrj8n_f55_monthly_quota',
			'nrj8n_f55_oauth_states',
			'nrj8n_f55_connections',
			'nrj8n_f55_sessions',
			'nrj8n_embedded_ipaas_sdks_f55',
		].map((t) => escape.tableName(t));
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT ${tables.map((t) => 'EXISTS(SELECT 1 FROM ' + t + ')').join(' OR ')} AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error(
				'Embedded rollback refused: preserve customer, consent, quota and invocation evidence.',
			);
		for (const table of tables) await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f55_immutable_scope')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f55_quota_guard')}()`);
	}
}
