import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nStripeEvidence1796655486720 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const meters = escape.tableName('nrj8n_stripe_billing_metering_f20'),
			events = escape.tableName('nrj8n_stripe_events_f20'),
			invoices = escape.tableName('nrj8n_stripe_invoices_f20');
		await runQuery(`CREATE TABLE ${meters}(
			id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,usage_source TEXT NOT NULL,usage_event_id TEXT NOT NULL,
			intent_json JSONB NOT NULL,intent_digest CHAR(64) NOT NULL CHECK(intent_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('pending','submitted')),receipt_id TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,usage_source,usage_event_id),
			CHECK(intent_json->>'id'=id AND intent_json->'usage'->>'tenantId'=tenant_id AND intent_json->'price'->>'tenantId'=tenant_id AND
				intent_json->'usage'->>'source'=usage_source AND intent_json->'usage'->>'eventId'=usage_event_id AND (intent_json->'usage'->>'billable')::boolean),
			CHECK((status='pending' AND receipt_id IS NULL) OR(status='submitted' AND receipt_id IS NOT NULL))
		)`);
		await runQuery(`CREATE TABLE ${events}(
			account_key TEXT NOT NULL,livemode BOOLEAN NOT NULL,event_id TEXT NOT NULL,tenant_id TEXT NOT NULL,
			event_digest CHAR(64) NOT NULL CHECK(event_digest~'^[a-f0-9]{64}$'),evidence_json JSONB NOT NULL,
			received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(account_key,livemode,event_id),
			CHECK(evidence_json->>'accountKey'=account_key AND (evidence_json->>'livemode')::boolean=livemode AND evidence_json->>'eventId'=event_id)
		)`);
		await runQuery(`CREATE TABLE ${invoices}(
			account_key TEXT NOT NULL,livemode BOOLEAN NOT NULL,invoice_id TEXT NOT NULL,tenant_id TEXT NOT NULL,
			projection_json JSONB NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(account_key,livemode,invoice_id),
			CHECK(projection_json->'invoice'->>'accountKey'=account_key AND (projection_json->'invoice'->>'livemode')::boolean=livemode AND
				projection_json->'invoice'->>'invoiceId'=invoice_id)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f20_invoice_tenant')} ON ${invoices}(tenant_id,updated_at)`,
		);
		const eventGuard = escape.functionName('nrj8n_f20_event_immutable'),
			meterGuard = escape.functionName('nrj8n_f20_meter_immutable'),
			invoiceGuard = escape.functionName('nrj8n_f20_invoice_ownership');
		await runQuery(
			`CREATE FUNCTION ${eventGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Stripe event history is immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f20_event_guard')} BEFORE UPDATE OR DELETE ON ${events} FOR EACH ROW EXECUTE FUNCTION ${eventGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${meterGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Stripe meter history is immutable'; END IF;
			IF (to_jsonb(NEW)-ARRAY['status','receipt_id','updated_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['status','receipt_id','updated_at'])
				OR (OLD.status='submitted' AND (NEW.status<>'submitted' OR NEW.receipt_id IS DISTINCT FROM OLD.receipt_id))
				THEN RAISE EXCEPTION 'Invalid Stripe meter transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f20_meter_guard')} BEFORE UPDATE OR DELETE ON ${meters} FOR EACH ROW EXECUTE FUNCTION ${meterGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${invoiceGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Stripe invoice history is immutable'; END IF;
			IF ROW(NEW.account_key,NEW.livemode,NEW.invoice_id,NEW.tenant_id) IS DISTINCT FROM ROW(OLD.account_key,OLD.livemode,OLD.invoice_id,OLD.tenant_id)
				THEN RAISE EXCEPTION 'Stripe invoice ownership is immutable'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f20_invoice_guard')} BEFORE UPDATE OR DELETE ON ${invoices} FOR EACH ROW EXECUTE FUNCTION ${invoiceGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const meters = escape.tableName('nrj8n_stripe_billing_metering_f20'),
			events = escape.tableName('nrj8n_stripe_events_f20'),
			invoices = escape.tableName('nrj8n_stripe_invoices_f20');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${meters}) OR EXISTS(SELECT 1 FROM ${events}) OR EXISTS(SELECT 1 FROM ${invoices}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Billing rollback blocked: preserve Stripe evidence.');
		for (const t of [invoices, events, meters]) await runQuery(`DROP TABLE ${t}`);
		for (const name of [
			'nrj8n_f20_invoice_ownership',
			'nrj8n_f20_event_immutable',
			'nrj8n_f20_meter_immutable',
		])
			await runQuery(`DROP FUNCTION ${escape.functionName(name)}()`);
	}
}
