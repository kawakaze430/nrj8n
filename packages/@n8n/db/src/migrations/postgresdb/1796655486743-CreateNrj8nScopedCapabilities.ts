import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nScopedCapabilities1796655486743 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_step_capability_tokens_f43');
		await runQuery(`CREATE TABLE ${t}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,claims_json JSONB NOT NULL CHECK(jsonb_typeof(claims_json)='object'),
			token_digest CHAR(64) NOT NULL CHECK(token_digest~'^[a-f0-9]{64}$'),issued_at_ms BIGINT NOT NULL CHECK(issued_at_ms>0),expires_at_ms BIGINT NOT NULL,
			status TEXT NOT NULL CHECK(status IN('active','consumed','revoked')),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			consumed_at_ms BIGINT,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			CHECK(expires_at_ms>issued_at_ms AND expires_at_ms-issued_at_ms<=300000),
			CHECK((claims_json->>'jti'=id AND claims_json->>'tenantId'=tenant_id AND (claims_json->>'issuedAtMs')::bigint=issued_at_ms AND (claims_json->>'expiresAtMs')::bigint=expires_at_ms) IS TRUE),
			CHECK((status='consumed')=(consumed_at_ms IS NOT NULL)),CHECK(consumed_at_ms IS NULL OR(consumed_at_ms>=issued_at_ms AND consumed_at_ms<expires_at_ms))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f43_tenant_expiry')} ON ${t}(tenant_id,status,expires_at_ms)`,
		);
		const guard = escape.functionName('nrj8n_f43_grant_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Capability grant evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.claims_json,NEW.token_digest,NEW.issued_at_ms,NEW.expires_at_ms,NEW.created_at) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.claims_json,OLD.token_digest,OLD.issued_at_ms,OLD.expires_at_ms,OLD.created_at) OR OLD.status<>'active' OR NEW.status NOT IN('consumed','revoked') OR NEW.version<>OLD.version+1
				THEN RAISE EXCEPTION 'Invalid capability state transition'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f43_grant_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_step_capability_tokens_f43'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error(
				'Capability rollback blocked: preserve active and consumed/revoked grant evidence.',
			);
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f43_grant_guard')}()`);
	}
}
