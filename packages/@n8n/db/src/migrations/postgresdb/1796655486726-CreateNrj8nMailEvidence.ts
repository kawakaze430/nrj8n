import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nMailEvidence1796655486726 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const messages = escape.tableName('nrj8n_comms_delivery_log_f26'),
			inbound = escape.tableName('nrj8n_r25_inbound_f26');
		await runQuery(`CREATE TABLE ${messages}(
			tenant_id TEXT NOT NULL,id UUID NOT NULL,workspace_id TEXT NOT NULL,profile_json JSONB NOT NULL,
			profile_digest CHAR(64) NOT NULL CHECK(profile_digest~'^[a-f0-9]{64}$'),reply_nonce CHAR(32) NOT NULL CHECK(reply_nonce~'^[a-f0-9]{32}$'),
			reply_key_id TEXT NOT NULL,reply_expires_ms BIGINT NOT NULL CHECK(reply_expires_ms>0),alias_digest CHAR(64) NOT NULL UNIQUE CHECK(alias_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('queued','enqueued','delivered','bounced')),receipt_json JSONB,receipt_signature CHAR(128) CHECK(receipt_signature~'^[a-f0-9]{128}$'),
			PRIMARY KEY(tenant_id,id),
			CHECK((profile_json->>'tenantId'=tenant_id AND profile_json->>'workspaceId'=workspace_id AND profile_json->>'dnsOwnershipVerified'='true' AND profile_json->>'dmarcAligned'='true' AND profile_json->>'mtaStsEnforced'='true') IS TRUE),
			CHECK((receipt_json IS NULL)=(receipt_signature IS NULL)),CHECK((status='queued')=(receipt_json IS NULL)),
			CHECK(receipt_json IS NULL OR (receipt_json->>'tenantId'=tenant_id AND receipt_json->>'messageId'=id::text AND receipt_json->>'profileDigest'=profile_digest AND receipt_json->>'contentDigest'=profile_json->>'contentDigest' AND receipt_json->>'replyAliasDigest'=alias_digest AND receipt_json->>'dkimAligned'='true' AND receipt_json->>'mtaStsEnforced'='true' AND receipt_json->>'dkimAlgorithm'=profile_json->>'dkimAlgorithm') IS TRUE)
		)`);
		await runQuery(`CREATE TABLE ${inbound}(
			tenant_id TEXT NOT NULL,event_id TEXT NOT NULL,message_id UUID NOT NULL,event_kind TEXT NOT NULL CHECK(event_kind IN('reply','delivered','bounced')),
			event_digest CHAR(64) NOT NULL CHECK(event_digest~'^[a-f0-9]{64}$'),reply_ref TEXT,reply_digest CHAR(64) CHECK(reply_digest~'^[a-f0-9]{64}$'),
			PRIMARY KEY(tenant_id,event_id),FOREIGN KEY(tenant_id,message_id) REFERENCES ${messages}(tenant_id,id),
			CHECK((event_kind='reply' AND reply_ref IS NOT NULL AND reply_digest IS NOT NULL) OR (event_kind<>'reply' AND reply_ref IS NULL AND reply_digest IS NULL))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f26_inbound_message_idx')} ON ${inbound}(tenant_id,message_id,event_kind)`,
		);
		const guard = escape.functionName('nrj8n_f26_message_guard'),
			eventGuard = escape.functionName('nrj8n_f26_inbound_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Mail evidence is immutable'; END IF;
			IF ROW(NEW.tenant_id,NEW.id,NEW.workspace_id,NEW.profile_json,NEW.profile_digest,NEW.reply_nonce,NEW.reply_key_id,NEW.reply_expires_ms,NEW.alias_digest) IS DISTINCT FROM
			ROW(OLD.tenant_id,OLD.id,OLD.workspace_id,OLD.profile_json,OLD.profile_digest,OLD.reply_nonce,OLD.reply_key_id,OLD.reply_expires_ms,OLD.alias_digest) THEN RAISE EXCEPTION 'Mail scope is immutable'; END IF;
			IF OLD.status='queued' AND NEW.status='enqueued' AND NEW.receipt_json IS NOT NULL THEN RETURN NEW; END IF;
			IF OLD.status='enqueued' AND NEW.status IN('delivered','bounced') AND ROW(NEW.receipt_json,NEW.receipt_signature) IS NOT DISTINCT FROM ROW(OLD.receipt_json,OLD.receipt_signature)
			AND EXISTS(SELECT 1 FROM ${inbound} WHERE tenant_id=NEW.tenant_id AND message_id=NEW.id AND event_kind=NEW.status) THEN RETURN NEW; END IF;
			RAISE EXCEPTION 'Invalid mail delivery transition';
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f26_message_transition')} BEFORE UPDATE OR DELETE ON ${messages} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(`CREATE FUNCTION ${eventGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'Inbound mail evidence is immutable'; END IF;
			IF EXISTS(SELECT 1 FROM ${inbound} WHERE tenant_id=NEW.tenant_id AND event_id=NEW.event_id AND event_digest=NEW.event_digest) THEN RETURN NEW; END IF;
			IF NOT EXISTS(SELECT 1 FROM ${messages} WHERE tenant_id=NEW.tenant_id AND id=NEW.message_id AND (status='enqueued' OR status='delivered' AND NEW.event_kind IN('reply','delivered'))) THEN RAISE EXCEPTION 'Invalid inbound mail state'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f26_inbound_immutable')} BEFORE INSERT OR UPDATE OR DELETE ON ${inbound} FOR EACH ROW EXECUTE FUNCTION ${eventGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const messages = escape.tableName('nrj8n_comms_delivery_log_f26'),
			inbound = escape.tableName('nrj8n_r25_inbound_f26');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${messages}) OR EXISTS(SELECT 1 FROM ${inbound}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Mail rollback blocked: preserve delivery and inbound evidence.');
		await runQuery(`DROP TABLE ${inbound}`);
		await runQuery(`DROP TABLE ${messages}`);
		for (const name of ['nrj8n_f26_inbound_guard', 'nrj8n_f26_message_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(name)}()`);
	}
}
