import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nImportPreviews1796655486719 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_import_previews_f19');
		await runQuery(`CREATE TABLE ${t}(
			id UUID PRIMARY KEY,tenant_id TEXT NOT NULL,workspace_id TEXT NOT NULL,template_name TEXT NOT NULL,
			source_platform TEXT NOT NULL CHECK(source_platform IN('n8n','make','zapier','custom')),preview_json JSONB NOT NULL,
			preview_digest CHAR(64) NOT NULL CHECK(preview_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('preview','instantiated','archived')),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),workflow_id TEXT,
			CHECK((jsonb_typeof(preview_json->'nodes')='array' AND jsonb_array_length(preview_json->'nodes') BETWEEN 1 AND 200 AND
				jsonb_typeof(preview_json->'edges')='array' AND jsonb_array_length(preview_json->'edges')<=500 AND
				jsonb_array_length(preview_json->'topologicalOrder')=jsonb_array_length(preview_json->'nodes')) IS TRUE),
			CHECK((status='preview' AND workflow_id IS NULL) OR (status='instantiated' AND workflow_id IS NOT NULL AND (preview_json->>'unmappedCount')::int=0) OR status='archived')
		)`);
		const guard = escape.functionName('nrj8n_f19_import_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.status='archived' THEN RAISE EXCEPTION 'Import evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workspace_id,NEW.template_name,NEW.source_platform,NEW.preview_json,NEW.preview_digest) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.workspace_id,OLD.template_name,OLD.source_platform,OLD.preview_json,OLD.preview_digest)
				OR NEW.version<>OLD.version+1 OR NOT ((OLD.status='preview' AND NEW.status='instantiated') OR
				(NEW.status='archived' AND NEW.workflow_id IS NOT DISTINCT FROM OLD.workflow_id))
				THEN RAISE EXCEPTION 'Invalid import transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f19_import_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_import_previews_f19'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('Import rollback blocked: preserve preview evidence.');
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f19_import_guard')}()`);
	}
}
