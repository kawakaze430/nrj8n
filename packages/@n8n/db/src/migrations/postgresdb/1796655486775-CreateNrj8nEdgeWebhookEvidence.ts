import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nEdgeWebhookEvidence1796655486775 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const events = escape.tableName('nrj8n_edge_webhook_responder_f75');
		await runQuery(`CREATE TABLE ${events}(
			id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,endpoint_id TEXT NOT NULL,region TEXT NOT NULL,
			payload_json JSONB NOT NULL,status TEXT NOT NULL CHECK(status IN('reserved','accepted_202','dispatched')),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),receipt_json JSONB,dispatch_receipt_json JSONB,
			lease_id TEXT,lease_until TIMESTAMPTZ,next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),publish_started_at TIMESTAMPTZ,accepted_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			CHECK((payload_json ?& ARRAY['binding','contentType','envelope','envelopeDigest'] AND
				payload_json->'binding'->>'eventId'=id AND payload_json->'binding'->>'tenantId'=tenant_id AND payload_json->'binding'->>'endpointId'=endpoint_id AND
				payload_json->'binding'->>'region'=region AND payload_json->'binding'->>'contentType'=payload_json->>'contentType' AND
				payload_json->'binding'->>'bodyDigest'~'^[a-f0-9]{64}$' AND payload_json->>'envelopeDigest'~'^[a-f0-9]{64}$' AND
				payload_json->'envelope' ?& ARRAY['keyId','nonce','tag','ciphertext'] AND NOT(payload_json ?| ARRAY['rawBody','signature','expectedHmacHex','secret'])) IS TRUE),
			CHECK((lease_id IS NULL)=(lease_until IS NULL)),
			CHECK(((status='reserved' AND receipt_json IS NULL AND dispatch_receipt_json IS NULL AND accepted_at IS NULL) OR
				(status IN('accepted_202','dispatched') AND jsonb_typeof(receipt_json)='object' AND accepted_at IS NOT NULL AND lease_id IS NULL AND
					receipt_json->>'messageId'=id AND receipt_json->>'region'=region AND receipt_json->>'stream'=payload_json->'binding'->>'stream' AND
					receipt_json->>'subject'=payload_json->'binding'->>'subject' AND
					receipt_json->>'envelopeDigest'=payload_json->>'envelopeDigest' AND (receipt_json->>'persisted')::boolean AND
					(receipt_json->>'sequence')::numeric BETWEEN 1 AND 18446744073709551615 AND
					((status='accepted_202' AND dispatch_receipt_json IS NULL) OR
					 (status='dispatched' AND jsonb_typeof(dispatch_receipt_json)='object' AND dispatch_receipt_json->>'eventId'=id AND
						dispatch_receipt_json->>'tenantId'=tenant_id AND dispatch_receipt_json->>'workflowId'=payload_json->'binding'->>'workflowId' AND
						dispatch_receipt_json->>'sequence'=receipt_json->>'sequence' AND (dispatch_receipt_json->>'durable')::boolean)))) IS TRUE)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f75_pending_region')} ON ${events}(tenant_id,region,next_attempt_at) WHERE status='reserved'`,
		);
		const guard = escape.functionName('nrj8n_f75_ingress_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Edge ingress history is immutable'; END IF;
			IF (to_jsonb(NEW)-ARRAY['status','version','receipt_json','dispatch_receipt_json','lease_id','lease_until','next_attempt_at','publish_started_at','accepted_at','updated_at']) IS DISTINCT FROM
				(to_jsonb(OLD)-ARRAY['status','version','receipt_json','dispatch_receipt_json','lease_id','lease_until','next_attempt_at','publish_started_at','accepted_at','updated_at']) OR
				(OLD.publish_started_at IS NOT NULL AND NEW.publish_started_at IS DISTINCT FROM OLD.publish_started_at) OR
				(OLD.status='reserved' AND NEW.status NOT IN('reserved','accepted_202')) OR
				(OLD.status='reserved' AND NEW.status='reserved' AND NEW.version<>OLD.version) OR
				(OLD.status='reserved' AND NEW.status='accepted_202' AND NEW.version<>OLD.version+1) OR
				(OLD.status='accepted_202' AND (NEW.status<>'dispatched' OR NEW.version<>OLD.version+1 OR NEW.receipt_json IS DISTINCT FROM OLD.receipt_json OR NEW.accepted_at IS DISTINCT FROM OLD.accepted_at)) OR
				OLD.status='dispatched' THEN RAISE EXCEPTION 'Invalid edge ingress evidence transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f75_ingress_immutable')} BEFORE UPDATE OR DELETE ON ${events} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const events = escape.tableName('nrj8n_edge_webhook_responder_f75');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${events}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Ingress rollback blocked: preserve verified webhook history.');
		await runQuery(`DROP TABLE ${events}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f75_ingress_guard')}()`);
	}
}
