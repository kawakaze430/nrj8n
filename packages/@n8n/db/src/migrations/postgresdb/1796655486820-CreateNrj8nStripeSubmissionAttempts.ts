import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nStripeSubmissionAttempts1796655486820 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_f20_stripe_attempts'),
			meters = escape.tableName('nrj8n_stripe_billing_metering_f20');
		await runQuery(`CREATE TABLE ${t}(
			identifier CHAR(64) PRIMARY KEY REFERENCES ${meters}(id),
			account_key TEXT NOT NULL,livemode BOOLEAN NOT NULL,request_digest CHAR(64) NOT NULL CHECK(request_digest~'^[a-f0-9]{64}$'),
			provider_binding_digest CHAR(64) NOT NULL CHECK(provider_binding_digest~'^[a-f0-9]{64}$'),
			first_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),receipt_json JSONB,confirmed_at TIMESTAMPTZ,
			CHECK((receipt_json IS NULL)=(confirmed_at IS NULL)),
			CHECK(receipt_json IS NULL OR ((receipt_json->>'identifier'=identifier AND receipt_json->>'accountKey'=account_key AND (receipt_json->>'livemode')::boolean=livemode AND receipt_json->>'receiptId'=identifier AND receipt_json->>'accepted'='true') IS TRUE))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f20_subscription_invoice')} ON ${escape.tableName('nrj8n_stripe_invoices_f20')}(tenant_id,account_key,livemode,(projection_json->'invoice'->>'subscriptionId'),updated_at DESC)`,
		);
		const guard = escape.functionName('nrj8n_f20_attempt_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.receipt_json IS NOT NULL OR NEW.receipt_json IS NULL OR NEW.confirmed_at IS NULL OR
			ROW(OLD.identifier,OLD.account_key,OLD.livemode,OLD.request_digest,OLD.provider_binding_digest,OLD.first_attempt_at) IS DISTINCT FROM ROW(NEW.identifier,NEW.account_key,NEW.livemode,NEW.request_digest,NEW.provider_binding_digest,NEW.first_attempt_at)
			THEN RAISE EXCEPTION 'Stripe submission evidence is immutable';END IF;RETURN NEW;END;$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f20_attempt_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_f20_stripe_attempts'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('Stripe submission rollback blocked: preserve idempotency evidence.');
		await runQuery(`DROP INDEX ${escape.indexName('nrj8n_f20_subscription_invoice')}`);
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f20_attempt_guard')}()`);
	}
}
