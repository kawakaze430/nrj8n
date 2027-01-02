import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nTypedMcpCatalog1796655486748 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_typed_mcp_catalogs_f48');
		await runQuery(`CREATE TABLE ${t}(
			id UUID PRIMARY KEY,tenant_id TEXT NOT NULL,workspace_id TEXT NOT NULL,source_ref TEXT NOT NULL,source_revision TEXT NOT NULL,
			direction TEXT NOT NULL CHECK(direction IN('client','export')),transport TEXT NOT NULL CHECK(transport IN('stdio','sse','streamable-http','native-workflow')),
			catalog_json JSONB NOT NULL,catalog_digest CHAR(64) NOT NULL CHECK(catalog_digest~'^[a-f0-9]{64}$'),
			observed_discovery_ms DOUBLE PRECISION NOT NULL CHECK(observed_discovery_ms>=0),status TEXT NOT NULL CHECK(status IN('compiled','mounted','paused','archived')),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),registry_receipt TEXT,
			CHECK((direction='export')=(transport='native-workflow')),
			CHECK((jsonb_typeof(catalog_json->'available')='array' AND jsonb_typeof(catalog_json->'unavailable')='array' AND
				jsonb_array_length(catalog_json->'available')+jsonb_array_length(catalog_json->'unavailable') BETWEEN 1 AND 200) IS TRUE),
			CHECK((status='compiled' AND registry_receipt IS NULL) OR (status<>'compiled' AND registry_receipt IS NOT NULL)),
			CHECK(status<>'mounted' OR jsonb_array_length(catalog_json->'available')>0)
		)`);
		const guard = escape.functionName('nrj8n_f48_catalog_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status='archived' THEN RAISE EXCEPTION 'Typed MCP catalog history is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workspace_id,NEW.source_ref,NEW.source_revision,NEW.direction,NEW.transport,NEW.catalog_json,NEW.catalog_digest,NEW.observed_discovery_ms) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.workspace_id,OLD.source_ref,OLD.source_revision,OLD.direction,OLD.transport,OLD.catalog_json,OLD.catalog_digest,OLD.observed_discovery_ms)
				OR NEW.version<>OLD.version+1 OR NOT ((OLD.status IN('compiled','paused') AND NEW.status='mounted') OR
				(OLD.status='mounted' AND NEW.status='paused') OR (OLD.status IN('compiled','paused') AND NEW.status='archived'))
				THEN RAISE EXCEPTION 'Invalid typed MCP registry transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f48_catalog_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_typed_mcp_catalogs_f48'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('Typed MCP rollback blocked: preserve registry evidence.');
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f48_catalog_guard')}()`);
	}
}
