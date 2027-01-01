import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nPackageRegistry1796655486766 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const p = escape.tableName('nrj8n_subworkflow_registry_f66'),
			r = escape.tableName('nrj8n_subworkflow_releases_f66'),
			c = escape.tableName('nrj8n_subworkflow_pins_f66'),
			g = escape.tableName('nrj8n_subworkflow_generations_f66');
		await runQuery(`CREATE TABLE ${p}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),owner_tenant_id TEXT NOT NULL,package_name TEXT NOT NULL,
			visibility TEXT NOT NULL CHECK(visibility IN('private_org','public_marketplace')),latest_semver TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			UNIQUE(owner_tenant_id,package_name))`);
		await runQuery(`CREATE TABLE ${r}(package_id CHAR(64) NOT NULL REFERENCES ${p}(id),semver TEXT NOT NULL,
			manifest_digest TEXT NOT NULL CHECK(manifest_digest~'^sha256:[a-f0-9]{64}$'),workflow_digest TEXT NOT NULL CHECK(workflow_digest~'^sha256:[a-f0-9]{64}$'),
			revision_digest CHAR(64) NOT NULL CHECK(revision_digest~'^[a-f0-9]{64}$'),receipt_id TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(package_id,semver))`);
		await runQuery(
			`ALTER TABLE ${p} ADD CONSTRAINT ${escape.indexName('nrj8n_f66_latest_ref')} FOREIGN KEY(id,latest_semver) REFERENCES ${r}(package_id,semver) DEFERRABLE INITIALLY DEFERRED`,
		);
		await runQuery(
			`CREATE TABLE ${g}(tenant_id TEXT NOT NULL,package_id CHAR(64) NOT NULL REFERENCES ${p}(id),generation INTEGER NOT NULL DEFAULT 0 CHECK(generation>=0),PRIMARY KEY(tenant_id,package_id))`,
		);
		await runQuery(`CREATE TABLE ${c}(tenant_id TEXT NOT NULL,package_id CHAR(64) NOT NULL,caller_workflow_id TEXT NOT NULL,semver TEXT NOT NULL,version INTEGER NOT NULL CHECK(version>0),
			PRIMARY KEY(tenant_id,package_id,caller_workflow_id),FOREIGN KEY(package_id,semver) REFERENCES ${r}(package_id,semver),
			FOREIGN KEY(tenant_id,package_id) REFERENCES ${g}(tenant_id,package_id))`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f66_package_consumers')} ON ${c}(package_id,tenant_id,semver)`,
		);
		const releaseGuard = escape.functionName('nrj8n_f66_release_guard'),
			packageGuard = escape.functionName('nrj8n_f66_package_guard'),
			pinGuard = escape.functionName('nrj8n_f66_pin_guard'),
			genGuard = escape.functionName('nrj8n_f66_generation_guard');
		await runQuery(
			`CREATE FUNCTION ${releaseGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Published subworkflow release is immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f66_release_immutable')} BEFORE UPDATE OR DELETE ON ${r} FOR EACH ROW EXECUTE FUNCTION ${releaseGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${packageGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Package identity is immutable'; END IF;
			IF ROW(NEW.id,NEW.owner_tenant_id,NEW.package_name,NEW.visibility) IS DISTINCT FROM ROW(OLD.id,OLD.owner_tenant_id,OLD.package_name,OLD.visibility)
				OR NEW.version<>OLD.version+1 OR NEW.latest_semver=OLD.latest_semver THEN RAISE EXCEPTION 'Invalid package revision'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f66_package_immutable')} BEFORE UPDATE OR DELETE ON ${p} FOR EACH ROW EXECUTE FUNCTION ${packageGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${pinGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Caller pin identity is immutable'; END IF;
			IF ROW(NEW.tenant_id,NEW.package_id,NEW.caller_workflow_id) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.package_id,OLD.caller_workflow_id)
				OR NEW.version<>OLD.version+1 OR NEW.semver=OLD.semver THEN RAISE EXCEPTION 'Invalid pin revision'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f66_pin_immutable')} BEFORE UPDATE OR DELETE ON ${c} FOR EACH ROW EXECUTE FUNCTION ${pinGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${genGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Generation history is immutable'; END IF;
			IF ROW(NEW.tenant_id,NEW.package_id) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.package_id) OR NEW.generation<>OLD.generation+1 THEN RAISE EXCEPTION 'Invalid caller generation'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f66_generation_immutable')} BEFORE UPDATE OR DELETE ON ${g} FOR EACH ROW EXECUTE FUNCTION ${genGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const p = escape.tableName('nrj8n_subworkflow_registry_f66'),
			r = escape.tableName('nrj8n_subworkflow_releases_f66'),
			c = escape.tableName('nrj8n_subworkflow_pins_f66'),
			g = escape.tableName('nrj8n_subworkflow_generations_f66');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${p}) OR EXISTS(SELECT 1 FROM ${r}) OR EXISTS(SELECT 1 FROM ${c}) OR EXISTS(SELECT 1 FROM ${g}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Registry rollback blocked: preserve package and pin history.');
		await runQuery(`ALTER TABLE ${p} DROP CONSTRAINT ${escape.indexName('nrj8n_f66_latest_ref')}`);
		for (const t of [c, g, r, p]) await runQuery(`DROP TABLE ${t}`);
		for (const f of [
			'nrj8n_f66_release_guard',
			'nrj8n_f66_package_guard',
			'nrj8n_f66_pin_guard',
			'nrj8n_f66_generation_guard',
		])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
