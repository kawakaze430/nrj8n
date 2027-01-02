import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nPortfolioTransport1796655486750 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const events = escape.tableName('nrj8n_portfolio_deliveries_f50'),
			dedup = escape.tableName('nrj8n_portfolio_dedup_f50'),
			nonce = escape.tableName('nrj8n_portfolio_nonces_f50');
		await runQuery(`CREATE TABLE ${events}(
			id UUID PRIMARY KEY,tenant_id TEXT NOT NULL,source_repo TEXT NOT NULL,event_identity CHAR(64) NOT NULL CHECK(event_identity~'^[a-f0-9]{64}$'),
			event_digest CHAR(64) NOT NULL CHECK(event_digest~'^[a-f0-9]{64}$'),canonical_job_id TEXT NOT NULL,canonical_event_ref TEXT NOT NULL,
			message_id CHAR(64) NOT NULL UNIQUE CHECK(message_id~'^[a-f0-9]{64}$'),subject TEXT NOT NULL,traceparent TEXT NOT NULL CHECK(traceparent~'^00-[a-f0-9]{32}-[a-f0-9]{16}-[a-f0-9]{2}$'),
			status TEXT NOT NULL CHECK(status IN('queued','retrying','dlq','delivered')),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			cycle INTEGER NOT NULL DEFAULT 1 CHECK(cycle>0),attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),max_attempts INTEGER NOT NULL CHECK(max_attempts BETWEEN 1 AND 10),
			dlq_until TIMESTAMPTZ,dlq_deadline TIMESTAMPTZ,receipt_json JSONB,receipt_signature CHAR(128) CHECK(receipt_signature~'^[a-f0-9]{128}$'),
			last_error TEXT CHECK(last_error IN('canonical_mismatch','transport_failed','provider_unknown','unsafe_provider','invalid_receipt')),
			UNIQUE(tenant_id,id),UNIQUE(tenant_id,id,event_identity,event_digest),UNIQUE(tenant_id,canonical_job_id),
			CHECK((status='delivered' AND receipt_json IS NOT NULL AND receipt_signature IS NOT NULL AND last_error IS NULL) OR
				(status<>'delivered' AND receipt_json IS NULL AND receipt_signature IS NULL)),
			CHECK((status='dlq' AND dlq_until IS NOT NULL AND dlq_deadline IS NOT NULL AND dlq_until=dlq_deadline) OR (status<>'dlq' AND dlq_until IS NULL)),
			CHECK(receipt_json IS NULL OR (receipt_json->>'tenantId'=tenant_id AND receipt_json->>'deliveryId'=id::text AND receipt_json->>'canonicalJobId'=canonical_job_id AND
				receipt_json->>'subject'=subject AND receipt_json->>'messageId'=message_id AND receipt_json->>'eventDigest'=event_digest AND (receipt_json->>'sequence')::bigint>0) IS TRUE)
		)`);
		await runQuery(`CREATE TABLE ${dedup}(
			tenant_id TEXT NOT NULL,event_identity CHAR(64) NOT NULL CHECK(event_identity~'^[a-f0-9]{64}$'),delivery_id UUID NOT NULL,event_digest CHAR(64) NOT NULL CHECK(event_digest~'^[a-f0-9]{64}$'),
			expires_at TIMESTAMPTZ NOT NULL,PRIMARY KEY(tenant_id,event_identity),
			FOREIGN KEY(tenant_id,delivery_id,event_identity,event_digest) REFERENCES ${events}(tenant_id,id,event_identity,event_digest) DEFERRABLE INITIALLY DEFERRED
		)`);
		await runQuery(`CREATE TABLE ${nonce}(
			tenant_id TEXT NOT NULL,source_repo TEXT NOT NULL,nonce TEXT NOT NULL CHECK(nonce~'^[a-f0-9]{32,64}$'),
			raw_digest CHAR(64) NOT NULL CHECK(raw_digest~'^[a-f0-9]{64}$'),delivery_id UUID NOT NULL,expires_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY(tenant_id,source_repo,nonce),FOREIGN KEY(tenant_id,delivery_id) REFERENCES ${events}(tenant_id,id) DEFERRABLE INITIALLY DEFERRED
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f50_expired_dedup')} ON ${dedup}(tenant_id,expires_at)`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f50_expired_nonce')} ON ${nonce}(tenant_id,expires_at)`,
		);
		const deliveryGuard = escape.functionName('nrj8n_f50_delivery_guard'),
			dedupGuard = escape.functionName('nrj8n_f50_dedup_guard'),
			nonceGuard = escape.functionName('nrj8n_f50_nonce_guard');
		await runQuery(`CREATE FUNCTION ${deliveryGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status='delivered' THEN RAISE EXCEPTION 'Portfolio delivery history is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.source_repo,NEW.event_identity,NEW.event_digest,NEW.canonical_job_id,NEW.canonical_event_ref,NEW.message_id,NEW.subject,NEW.traceparent,NEW.max_attempts) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.source_repo,OLD.event_identity,OLD.event_digest,OLD.canonical_job_id,OLD.canonical_event_ref,OLD.message_id,OLD.subject,OLD.traceparent,OLD.max_attempts)
				OR NEW.version<>OLD.version+1 OR (OLD.dlq_deadline IS NOT NULL AND NEW.dlq_deadline IS DISTINCT FROM OLD.dlq_deadline)
				THEN RAISE EXCEPTION 'Portfolio immutable delivery binding changed'; END IF;
			IF OLD.status='dlq' THEN
				IF OLD.dlq_until<=clock_timestamp() OR NEW.status<>'queued' OR NEW.cycle<>OLD.cycle+1 OR NEW.attempts<>0 THEN RAISE EXCEPTION 'Invalid DLQ replay'; END IF;
			ELSIF NEW.status NOT IN('retrying','dlq','delivered') OR NEW.cycle<>OLD.cycle OR NEW.attempts<=OLD.attempts
				OR (NEW.status='retrying' AND NEW.attempts>=NEW.max_attempts) OR (NEW.status='dlq' AND NEW.attempts<NEW.max_attempts)
				THEN RAISE EXCEPTION 'Invalid delivery outcome'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f50_delivery_immutable')} BEFORE UPDATE OR DELETE ON ${events} FOR EACH ROW EXECUTE FUNCTION ${deliveryGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${dedupGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF OLD.expires_at>clock_timestamp() OR NOT EXISTS(SELECT 1 FROM ${events} WHERE tenant_id=OLD.tenant_id AND id=OLD.delivery_id AND (status='delivered' OR (status='dlq' AND dlq_until<=clock_timestamp())))
				THEN RAISE EXCEPTION 'Active or recoverable portfolio dedup identity is immutable'; END IF;
			IF TG_OP='DELETE' THEN RETURN OLD; END IF;
			IF ROW(NEW.tenant_id,NEW.event_identity) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.event_identity) OR NEW.expires_at<=clock_timestamp()
				THEN RAISE EXCEPTION 'Invalid portfolio dedup replacement'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f50_dedup_immutable')} BEFORE UPDATE OR DELETE ON ${dedup} FOR EACH ROW EXECUTE FUNCTION ${dedupGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${nonceGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP<>'DELETE' OR OLD.expires_at>clock_timestamp() THEN RAISE EXCEPTION 'Portfolio nonce evidence is immutable until expiry'; END IF;
			RETURN OLD;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f50_nonce_immutable')} BEFORE UPDATE OR DELETE ON ${nonce} FOR EACH ROW EXECUTE FUNCTION ${nonceGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const events = escape.tableName('nrj8n_portfolio_deliveries_f50'),
			dedup = escape.tableName('nrj8n_portfolio_dedup_f50'),
			nonce = escape.tableName('nrj8n_portfolio_nonces_f50');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${events}) OR EXISTS(SELECT 1 FROM ${dedup}) OR EXISTS(SELECT 1 FROM ${nonce}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('Portfolio rollback blocked: retain durable delivery evidence.');
		for (const t of [nonce, dedup, events]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f50_nonce_guard', 'nrj8n_f50_dedup_guard', 'nrj8n_f50_delivery_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
