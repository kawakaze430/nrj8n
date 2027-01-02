import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nHitlCardGrants1796655486754 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_hitl_card_grants_f54');
		await runQuery(`CREATE TABLE ${t}(
			id UUID PRIMARY KEY,tenant_id TEXT NOT NULL,binding_json JSONB NOT NULL,
			not_before_ms BIGINT NOT NULL CHECK(not_before_ms>=0),expires_at_ms BIGINT NOT NULL CHECK(expires_at_ms>not_before_ms),
			status TEXT NOT NULL CHECK(status IN('scheduled','queued','consumed')),UNIQUE(tenant_id,id),
			decision_json JSONB,request_digest CHAR(64) CHECK(request_digest~'^[a-f0-9]{64}$'),
			audit_signature CHAR(64) CHECK(audit_signature~'^[a-f0-9]{64}$'),decided_at_ms BIGINT,
			CHECK((binding_json ?& ARRAY['id','tenantId','approvalId','approvalVersion','recipientActorId','channel','previewKind','previewDigest','destinationRef','notBeforeMs','expiresAtMs','keyId']
				AND binding_json->>'id'=id::text AND binding_json->>'tenantId'=tenant_id
				AND (binding_json->>'notBeforeMs')::bigint=not_before_ms AND (binding_json->>'expiresAtMs')::bigint=expires_at_ms
				AND (binding_json->>'approvalVersion')::int>0 AND binding_json->>'previewDigest'~'^[a-f0-9]{64}$'
				AND binding_json->>'channel' IN('slack','teams','r25_email','r40_plane','web')
				AND binding_json->>'previewKind' IN('email_draft','sql_mutation','invoice_amount','pr_diff')) IS TRUE),
			CHECK((status='consumed' AND decision_json IS NOT NULL AND request_digest IS NOT NULL AND audit_signature IS NOT NULL
				AND decided_at_ms>=not_before_ms AND decided_at_ms<expires_at_ms) IS TRUE OR
				(status<>'consumed' AND decision_json IS NULL AND request_digest IS NULL AND audit_signature IS NULL AND decided_at_ms IS NULL))
		)`);
		await runQuery(`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f54_card_recipient')} ON ${t}
			(tenant_id,(binding_json->>'approvalId'),(binding_json->>'approvalVersion'),(binding_json->>'recipientActorId'),(binding_json->>'channel'))`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f54_due')} ON ${t}(tenant_id,not_before_ms) WHERE status='scheduled'`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f54_web_inbox')} ON ${t}(tenant_id,(binding_json->>'recipientActorId'),id) WHERE status='queued' AND binding_json->>'channel'='web'`,
		);
		const evidence = escape.tableName('nrj8n_f54_delivery_evidence');
		await runQuery(`CREATE TABLE ${evidence}(
			tenant_id TEXT NOT NULL,card_id UUID NOT NULL,receipt JSONB NOT NULL,proof JSONB NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(tenant_id,card_id),FOREIGN KEY(tenant_id,card_id) REFERENCES ${t}(tenant_id,id),
			CHECK ((receipt->>'cardId'=card_id::text AND receipt->>'deliveryKey'=('f54-delivery:'||card_id::text) AND proof->'body'->'principal'->>'tenantId'=tenant_id AND proof->'receipt'=receipt AND proof->>'signature'~'^[a-f0-9]{128}$') IS TRUE)
		)`);
		const deliveryGuard = escape.functionName('nrj8n_f54_delivery_guard');
		await runQuery(
			`CREATE FUNCTION ${deliveryGuard}() RETURNS trigger LANGUAGE plpgsql AS $f54$ BEGIN RAISE EXCEPTION 'Approval delivery evidence immutable'; END; $f54$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f54_delivery_immutable')} BEFORE UPDATE OR DELETE ON ${evidence} FOR EACH ROW EXECUTE FUNCTION ${deliveryGuard}()`,
		);
		const guard = escape.functionName('nrj8n_f54_card_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status='consumed' THEN RAISE EXCEPTION 'Approval card evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.binding_json,NEW.not_before_ms,NEW.expires_at_ms) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.binding_json,OLD.not_before_ms,OLD.expires_at_ms)
				OR NOT ((OLD.status='scheduled' AND NEW.status='queued') OR (OLD.status='queued' AND NEW.status='consumed'))
				THEN RAISE EXCEPTION 'Invalid approval card transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f54_card_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_hitl_card_grants_f54'),
			evidence = escape.tableName('nrj8n_f54_delivery_evidence'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) OR EXISTS(SELECT 1 FROM ${evidence}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Approval card rollback blocked: preserve signed action evidence.');
		await runQuery(`DROP TABLE ${evidence}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f54_delivery_guard')}()`);
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f54_card_guard')}()`);
	}
}
