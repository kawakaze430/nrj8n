import type { MigrationContext, ReversibleMigration } from '../migration-types';

/** Registered F02 signed event state. Shared foundation outbox owns the delivery lease. */
export class CreateNrj8nCloudEventsBusState1796655486702 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f02_state_f02');
		await runQuery(`CREATE TABLE ${table} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN
				('queued','published','delivered','retrying','dead_lettered','acknowledged')),
			payload_json JSONB NOT NULL,
			audit_checksum CHAR(64) NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id, idempotency_key),
			CHECK (jsonb_typeof(payload_json) = 'object' AND
				payload_json ?& ARRAY['targetChannel','envelope','hmacSignatureHex',
					'requestDigestSha256','deliveryAttempts','maxDeliveryAttempts'] AND
				jsonb_typeof(payload_json->'envelope') = 'object' AND
				(payload_json->'envelope') ? 'tenantid' AND
				jsonb_typeof(payload_json->'envelope'->'tenantid') = 'string' AND
				payload_json->'envelope'->>'tenantid' = tenant_id AND
				jsonb_typeof(payload_json->'targetChannel') = 'string' AND
				payload_json->>'targetChannel' IN ('internal-bus','webhook','grpc-stream','dead-letter') AND
				jsonb_typeof(payload_json->'hmacSignatureHex') = 'string' AND
				payload_json->>'hmacSignatureHex' ~ '^[a-f0-9]{64}$' AND
				jsonb_typeof(payload_json->'requestDigestSha256') = 'string' AND
				payload_json->>'requestDigestSha256' ~ '^[a-f0-9]{64}$' AND
				jsonb_typeof(payload_json->'deliveryAttempts') = 'number' AND
				(payload_json->>'deliveryAttempts')::integer >= 0 AND
				jsonb_typeof(payload_json->'maxDeliveryAttempts') = 'number' AND
				(payload_json->>'maxDeliveryAttempts')::integer BETWEEN 1 AND 20)
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f02_tenant_updated')}
			ON ${table} (tenant_id, updated_at DESC)`);
		const inbox = escape.tableName('nrj8n_f02_internal_inbox');
		await runQuery(`CREATE TABLE ${inbox} (
			cursor BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, job_id TEXT NOT NULL, event_id TEXT NOT NULL,
			envelope_json JSONB NOT NULL, signature CHAR(64) NOT NULL CHECK(signature~'^[a-f0-9]{64}$'),
			checksum CHAR(64) NOT NULL CHECK(checksum~'^[a-f0-9]{64}$'),
			UNIQUE(tenant_id,job_id), UNIQUE(tenant_id,event_id),
			CHECK((jsonb_typeof(envelope_json)='object' AND envelope_json->>'tenantid'=tenant_id
				AND envelope_json->>'id'=event_id) IS TRUE)
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f02_inbox_cursor')} ON ${inbox}(tenant_id,cursor)`);
		const receipts = escape.tableName('nrj8n_f02_external_receipts');
		await runQuery(`CREATE TABLE ${receipts} (
			tenant_id TEXT NOT NULL, job_id TEXT NOT NULL, event_id TEXT NOT NULL, delivery_attempt INTEGER NOT NULL CHECK(delivery_attempt>0),
			signature CHAR(64) NOT NULL CHECK(signature~'^[a-f0-9]{64}$'), received_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			PRIMARY KEY(tenant_id,job_id), UNIQUE(tenant_id,event_id)
		)`);
		const inboxGuard = escape.functionName('nrj8n_f02_inbox_guard');
		await runQuery(`CREATE FUNCTION ${inboxGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'CloudEvent inbox and external receipts are immutable'; END; $$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f02_inbox_immutable')} BEFORE UPDATE OR DELETE ON ${inbox}
			FOR EACH ROW EXECUTE FUNCTION ${inboxGuard}()`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f02_receipt_immutable')} BEFORE UPDATE OR DELETE ON ${receipts}
			FOR EACH ROW EXECUTE FUNCTION ${inboxGuard}()`);
		const guard = escape.functionName('nrj8n_f02_event_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP = 'DELETE' THEN
					IF OLD.status NOT IN ('acknowledged','dead_lettered') THEN
						RAISE EXCEPTION 'Pending CloudEvent cannot be deleted';
					END IF;
					RETURN OLD;
				END IF;
				IF OLD.status IN ('acknowledged','dead_lettered') OR
					NEW.id IS DISTINCT FROM OLD.id OR
					NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					NEW.version <> OLD.version + 1 OR
					(NEW.payload_json - ARRAY['deliveryAttempts','degradedFallbackUsed']) IS DISTINCT FROM
					(OLD.payload_json - ARRAY['deliveryAttempts','degradedFallbackUsed']) THEN
					RAISE EXCEPTION 'CloudEvent identity or terminal state is immutable';
				END IF;
				IF (NEW.payload_json->>'deliveryAttempts')::integer <
					(OLD.payload_json->>'deliveryAttempts')::integer THEN
					RAISE EXCEPTION 'CloudEvent delivery attempts cannot move backwards';
				END IF;
				IF OLD.status = 'delivered' AND NEW.status <> 'acknowledged' THEN
					RAISE EXCEPTION 'Delivered CloudEvent can only be acknowledged';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f02_event_immutable')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f02_state_f02');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) OR EXISTS(SELECT 1 FROM ${escape.tableName('nrj8n_f02_internal_inbox')}) OR EXISTS(SELECT 1 FROM ${escape.tableName('nrj8n_f02_external_receipts')}) AS has_data`,
		);
		const hasData: unknown = rows[0]?.has_data;
		if (typeof hasData !== 'boolean' || hasData) {
			throw new Error('CloudEvents rollback blocked: preserve signed event state first.');
		}
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_f02_external_receipts')}`);
		await runQuery(`DROP TABLE ${escape.tableName('nrj8n_f02_internal_inbox')}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f02_inbox_guard')}()`);
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f02_event_guard')}()`);
	}
}
