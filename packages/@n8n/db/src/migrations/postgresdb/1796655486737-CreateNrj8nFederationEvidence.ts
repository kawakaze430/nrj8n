import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nFederationEvidence1796655486737 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const heads = escape.tableName('nrj8n_f37_listing_heads'),
			listings = escape.tableName('nrj8n_f37_listings'),
			links = escape.tableName('nrj8n_ecosystem_federation_links_f37'),
			tickets = escape.tableName('nrj8n_f37_tickets');
		await runQuery(
			`CREATE TABLE ${heads}(owner_tenant_id TEXT NOT NULL,listing_id TEXT NOT NULL,workspace_id TEXT NOT NULL,current_revision INTEGER NOT NULL CHECK(current_revision>0),status TEXT NOT NULL CHECK(status IN('active','revoked')),PRIMARY KEY(owner_tenant_id,listing_id))`,
		);
		await runQuery(
			`CREATE TABLE ${listings}(owner_tenant_id TEXT NOT NULL,listing_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),digest CHAR(64) NOT NULL CHECK(digest~'^[a-f0-9]{64}$'),body JSONB NOT NULL,signature CHAR(128) NOT NULL CHECK(signature~'^[a-f0-9]{128}$'),approval JSONB NOT NULL,approval_signature CHAR(128) NOT NULL CHECK(approval_signature~'^[a-f0-9]{128}$'),published_at_ms BIGINT NOT NULL CHECK(published_at_ms>0),PRIMARY KEY(owner_tenant_id,listing_id,revision),UNIQUE(owner_tenant_id,listing_id,digest),FOREIGN KEY(owner_tenant_id,listing_id) REFERENCES ${heads}(owner_tenant_id,listing_id),CHECK((body->>'ownerTenantId'=owner_tenant_id AND body->>'listingId'=listing_id AND (body->>'revision')::integer=revision AND approval->>'tenantId'=owner_tenant_id AND approval->>'workspaceId'=body->>'workspaceId' AND approval->>'bindingDigest'=digest AND approval->>'purpose'='publish-listing') IS TRUE))`,
		);
		await runQuery(
			`ALTER TABLE ${heads} ADD CONSTRAINT ${escape.columnName('nrj8n_f37_current_revision_fk')} FOREIGN KEY(owner_tenant_id,listing_id,current_revision) REFERENCES ${listings}(owner_tenant_id,listing_id,revision) DEFERRABLE INITIALLY DEFERRED`,
		);
		await runQuery(
			`CREATE TABLE ${links}(id UUID PRIMARY KEY,owner_tenant_id TEXT NOT NULL,partner_tenant_id TEXT NOT NULL CHECK(partner_tenant_id<>owner_tenant_id),listing_id TEXT NOT NULL,listing_digest CHAR(64) NOT NULL CHECK(listing_digest~'^[a-f0-9]{64}$'),nonce CHAR(64) NOT NULL CHECK(nonce~'^[a-f0-9]{64}$'),acceptance JSONB NOT NULL,acceptance_signature CHAR(128) NOT NULL CHECK(acceptance_signature~'^[a-f0-9]{128}$'),approval JSONB NOT NULL,approval_signature CHAR(128) NOT NULL CHECK(approval_signature~'^[a-f0-9]{128}$'),capabilities JSONB NOT NULL,status TEXT NOT NULL CHECK(status IN('active','suspended','revoked')),version INTEGER NOT NULL CHECK(version>0),expires_at_ms BIGINT NOT NULL CHECK(expires_at_ms>0),negotiation_ms DOUBLE PRECISION NOT NULL CHECK(negotiation_ms>=0 AND negotiation_ms<=60000),UNIQUE(owner_tenant_id,partner_tenant_id,nonce),FOREIGN KEY(owner_tenant_id,listing_id,listing_digest) REFERENCES ${listings}(owner_tenant_id,listing_id,digest),CHECK((acceptance->>'ownerTenantId'=owner_tenant_id AND acceptance->>'partnerTenantId'=partner_tenant_id AND acceptance->>'listingId'=listing_id AND acceptance->>'listingDigest'=listing_digest AND acceptance->>'nonce'=nonce AND (acceptance->>'expiresAtMs')::bigint=expires_at_ms AND approval->>'tenantId'=partner_tenant_id AND approval->>'workspaceId'=acceptance->>'partnerWorkspaceId' AND approval->>'purpose'='accept-link' AND jsonb_array_length(capabilities) BETWEEN 1 AND 5) IS TRUE))`,
		);
		await runQuery(
			`CREATE TABLE ${tickets}(id UUID PRIMARY KEY,link_id UUID NOT NULL REFERENCES ${links}(id),operation_ref TEXT NOT NULL,request JSONB NOT NULL,binding_digest CHAR(64) NOT NULL CHECK(binding_digest~'^[a-f0-9]{64}$'),approval JSONB NOT NULL,approval_signature CHAR(128) NOT NULL CHECK(approval_signature~'^[a-f0-9]{128}$'),grant_ref TEXT NOT NULL,expires_at_ms BIGINT NOT NULL CHECK(expires_at_ms>0),status TEXT NOT NULL CHECK(status IN('queued','consumed')),UNIQUE(link_id,operation_ref),CHECK((request->>'linkId'=link_id::text AND request->>'operationRef'=operation_ref AND approval->>'bindingDigest'=binding_digest AND approval->>'purpose'='request-access' AND expires_at_ms<=(approval->>'expiresAtMs')::bigint) IS TRUE))`,
		);
		const immutable = escape.functionName('nrj8n_f37_listing_immutable'),
			headGuard = escape.functionName('nrj8n_f37_head_guard'),
			linkGuard = escape.functionName('nrj8n_f37_link_guard'),
			ticketGuard = escape.functionName('nrj8n_f37_ticket_guard');
		await runQuery(
			`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Federation listing evidence immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f37_listing_immutable')} BEFORE UPDATE OR DELETE ON ${listings} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${headGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR OLD.status='revoked' OR ROW(NEW.owner_tenant_id,NEW.listing_id,NEW.workspace_id) IS DISTINCT FROM ROW(OLD.owner_tenant_id,OLD.listing_id,OLD.workspace_id) OR NOT ((NEW.status='active' AND NEW.current_revision=OLD.current_revision+1) OR (NEW.status='revoked' AND NEW.current_revision=OLD.current_revision)) THEN RAISE EXCEPTION 'Federation listing transition denied'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f37_head_transition')} BEFORE UPDATE OR DELETE ON ${heads} FOR EACH ROW EXECUTE FUNCTION ${headGuard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${linkGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR OLD.status='revoked' OR NEW.status='active' OR OLD.status=NEW.status OR NEW.version<>OLD.version+1 OR (to_jsonb(NEW)-'status'-'version') IS DISTINCT FROM (to_jsonb(OLD)-'status'-'version') THEN RAISE EXCEPTION 'Federation link evidence immutable or transition denied'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f37_link_transition')} BEFORE UPDATE OR DELETE ON ${links} FOR EACH ROW EXECUTE FUNCTION ${linkGuard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${ticketGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR OLD.status<>'queued' OR NEW.status<>'consumed' OR (to_jsonb(NEW)-'status') IS DISTINCT FROM (to_jsonb(OLD)-'status') THEN RAISE EXCEPTION 'Federation access ticket evidence immutable or already consumed'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f37_ticket_transition')} BEFORE UPDATE OR DELETE ON ${tickets} FOR EACH ROW EXECUTE FUNCTION ${ticketGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const heads = escape.tableName('nrj8n_f37_listing_heads'),
			listings = escape.tableName('nrj8n_f37_listings'),
			links = escape.tableName('nrj8n_ecosystem_federation_links_f37'),
			tickets = escape.tableName('nrj8n_f37_tickets');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${heads}) OR EXISTS(SELECT 1 FROM ${listings}) OR EXISTS(SELECT 1 FROM ${links}) OR EXISTS(SELECT 1 FROM ${tickets}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error(
				'Federation rollback blocked: preserve signed bilateral consent and access evidence.',
			);
		await runQuery(
			`ALTER TABLE ${heads} DROP CONSTRAINT ${escape.columnName('nrj8n_f37_current_revision_fk')}`,
		);
		for (const t of [tickets, links, listings, heads]) await runQuery(`DROP TABLE ${t}`);
		for (const f of [
			'nrj8n_f37_ticket_guard',
			'nrj8n_f37_link_guard',
			'nrj8n_f37_head_guard',
			'nrj8n_f37_listing_immutable',
		])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
