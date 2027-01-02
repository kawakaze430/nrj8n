import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nIcuEvidence1796655486733 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const bundles = escape.tableName('nrj8n_i18n_override_bundles_f33'),
			revisions = escape.tableName('nrj8n_f33_revisions');
		await runQuery(
			`CREATE TABLE ${bundles}(tenant_id TEXT NOT NULL,id UUID NOT NULL,workspace_id TEXT NOT NULL,catalog_ref TEXT NOT NULL,base_json JSONB NOT NULL,catalog_digest CHAR(64) NOT NULL CHECK(catalog_digest~'^[a-f0-9]{64}$'),locale TEXT NOT NULL,version INTEGER NOT NULL CHECK(version>0),current_digest CHAR(64) NOT NULL CHECK(current_digest~'^[a-f0-9]{64}$'),PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,workspace_id,catalog_ref,locale,catalog_digest),CHECK((base_json->>'tenantId'=tenant_id AND base_json->>'workspaceId'=workspace_id AND base_json->>'catalogRef'=catalog_ref AND base_json->>'catalogDigest'=catalog_digest) IS TRUE))`,
		);
		await runQuery(
			`CREATE TABLE ${revisions}(tenant_id TEXT NOT NULL,bundle_id UUID NOT NULL,version INTEGER NOT NULL CHECK(version>0),override_json JSONB NOT NULL,compiled_gzip BYTEA NOT NULL,bundle_digest CHAR(64) NOT NULL CHECK(bundle_digest~'^[a-f0-9]{64}$'),gzipped_bytes INTEGER NOT NULL CHECK(gzipped_bytes BETWEEN 1 AND 15359),fallback_count INTEGER NOT NULL CHECK(fallback_count BETWEEN 0 AND 512),text_direction TEXT NOT NULL CHECK(text_direction IN('rtl','ltr')),region_pack TEXT NOT NULL CHECK(region_pack IN('GLOBAL','EU-GDPR','US-CCPA','MENA-RTL','APAC-PDPA')),currency_code CHAR(3) NOT NULL CHECK(currency_code~'^[A-Z]{3}$'),time_zone TEXT NOT NULL,PRIMARY KEY(tenant_id,bundle_id,version),UNIQUE(tenant_id,bundle_id,version,bundle_digest),FOREIGN KEY(tenant_id,bundle_id) REFERENCES ${bundles}(tenant_id,id),CHECK(octet_length(compiled_gzip)=gzipped_bytes AND encode(sha256(compiled_gzip),'hex')=bundle_digest),CHECK(jsonb_typeof(override_json)='object'))`,
		);
		await runQuery(
			`ALTER TABLE ${bundles} ADD CONSTRAINT nrj8n_f33_current_fk FOREIGN KEY(tenant_id,id,version,current_digest) REFERENCES ${revisions}(tenant_id,bundle_id,version,bundle_digest) DEFERRABLE INITIALLY DEFERRED`,
		);
		const guard = escape.functionName('nrj8n_f33_bundle_guard'),
			immutable = escape.functionName('nrj8n_f33_revision_immutable');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR NEW.version<>OLD.version+1 OR ROW(NEW.tenant_id,NEW.id,NEW.workspace_id,NEW.catalog_ref,NEW.base_json,NEW.catalog_digest,NEW.locale) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.workspace_id,OLD.catalog_ref,OLD.base_json,OLD.catalog_digest,OLD.locale) THEN RAISE EXCEPTION 'Locale source identity is immutable'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f33_version_guard')} BEFORE UPDATE OR DELETE ON ${bundles} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Compiled locale revision is immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f33_revision_guard')} BEFORE UPDATE OR DELETE ON ${revisions} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const bundles = escape.tableName('nrj8n_i18n_override_bundles_f33'),
			revisions = escape.tableName('nrj8n_f33_revisions');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${bundles}) OR EXISTS(SELECT 1 FROM ${revisions}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Locale rollback blocked: preserve pinned source and compiled revisions.');
		await runQuery(`ALTER TABLE ${bundles} DROP CONSTRAINT nrj8n_f33_current_fk`);
		await runQuery(`DROP TABLE ${revisions}`);
		await runQuery(`DROP TABLE ${bundles}`);
		for (const f of ['nrj8n_f33_revision_immutable', 'nrj8n_f33_bundle_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
