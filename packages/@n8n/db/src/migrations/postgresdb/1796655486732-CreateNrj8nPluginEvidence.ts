import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nPluginEvidence1796655486732 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const installs = escape.tableName('nrj8n_installed_extensions_f32'),
			invocations = escape.tableName('nrj8n_f32_invocations'),
			kv = escape.tableName('nrj8n_f32_kv');
		await runQuery(`CREATE TABLE ${installs}(tenant_id TEXT NOT NULL,id UUID NOT NULL,workspace_id TEXT NOT NULL,plugin_ref TEXT NOT NULL,manifest_json JSONB NOT NULL,manifest_digest CHAR(64) NOT NULL CHECK(manifest_digest~'^[a-f0-9]{64}$'),signature CHAR(128) NOT NULL CHECK(signature~'^[a-f0-9]{128}$'),grant_json JSONB NOT NULL,grant_digest CHAR(64) NOT NULL CHECK(grant_digest~'^[a-f0-9]{64}$'),enabled BOOLEAN NOT NULL,version INTEGER NOT NULL CHECK(version>0),validation_ms DOUBLE PRECISION NOT NULL CHECK(validation_ms>0 AND validation_ms<=10000),PRIMARY KEY(tenant_id,id),
			CHECK((manifest_json->>'abi'='nrj8n-hook-v1' AND grant_json->>'tenantId'=tenant_id AND grant_json->>'workspaceId'=workspace_id AND grant_json->>'pluginRef'=plugin_ref AND grant_json->>'manifestDigest'=manifest_digest AND (manifest_json->'capabilities') @> (grant_json->'capabilities') AND (grant_json->'capabilities') @> (manifest_json->'capabilities')) IS TRUE))`);
		await runQuery(`CREATE TABLE ${invocations}(tenant_id TEXT NOT NULL,installation_id UUID NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,request_digest CHAR(64) NOT NULL CHECK(request_digest~'^[a-f0-9]{64}$'),output_digest CHAR(64) NOT NULL CHECK(output_digest~'^[a-f0-9]{64}$'),effect_count INTEGER NOT NULL CHECK(effect_count BETWEEN 0 AND 16),cold_start_ms DOUBLE PRECISION NOT NULL CHECK(cold_start_ms>0 AND cold_start_ms<=10000),effects_json JSONB NOT NULL,
			PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,installation_id,actor_id,idempotency_key),FOREIGN KEY(tenant_id,installation_id) REFERENCES ${installs}(tenant_id,id),CHECK(jsonb_typeof(effects_json)='array' AND jsonb_array_length(effects_json)=effect_count))`);
		await runQuery(
			`CREATE TABLE ${kv}(tenant_id TEXT NOT NULL,installation_id UUID NOT NULL,key TEXT NOT NULL CHECK(length(key) BETWEEN 1 AND 160),value_json JSONB NOT NULL,version INTEGER NOT NULL CHECK(version>0),PRIMARY KEY(tenant_id,installation_id,key),FOREIGN KEY(tenant_id,installation_id) REFERENCES ${installs}(tenant_id,id))`,
		);
		const guard = escape.functionName('nrj8n_f32_install_guard'),
			invokeGuard = escape.functionName('nrj8n_f32_invoke_guard'),
			kvGuard = escape.functionName('nrj8n_f32_kv_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR NEW.version<>OLD.version+1 OR ROW(NEW.tenant_id,NEW.id,NEW.workspace_id,NEW.plugin_ref,NEW.manifest_json,NEW.manifest_digest,NEW.signature,NEW.grant_json,NEW.grant_digest,NEW.validation_ms) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.workspace_id,OLD.plugin_ref,OLD.manifest_json,OLD.manifest_digest,OLD.signature,OLD.grant_json,OLD.grant_digest,OLD.validation_ms) THEN RAISE EXCEPTION 'Plugin install evidence is immutable'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f32_install_version')} BEFORE UPDATE OR DELETE ON ${installs} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(`CREATE FUNCTION ${invokeGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'Plugin invocation evidence is immutable'; END IF;
			IF NOT EXISTS(SELECT 1 FROM ${installs} WHERE tenant_id=NEW.tenant_id AND id=NEW.installation_id AND enabled) THEN RAISE EXCEPTION 'Plugin disabled'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f32_invoke_immutable')} BEFORE INSERT OR UPDATE OR DELETE ON ${invocations} FOR EACH ROW EXECUTE FUNCTION ${invokeGuard}()`,
		);
		await runQuery(`CREATE FUNCTION ${kvGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Plugin KV deletion prohibited'; END IF;
			IF TG_OP='UPDATE' AND (NEW.version<>OLD.version+1 OR ROW(NEW.tenant_id,NEW.installation_id,NEW.key) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.installation_id,OLD.key)) THEN RAISE EXCEPTION 'Plugin KV identity/version invalid'; END IF;
			IF NOT EXISTS(SELECT 1 FROM ${installs} AS i CROSS JOIN LATERAL jsonb_array_elements_text(i.grant_json->'kvPrefixes') AS p(prefix) WHERE i.tenant_id=NEW.tenant_id AND i.id=NEW.installation_id AND i.enabled AND i.grant_json->'capabilities' ? 'kv:tenant-scoped' AND left(NEW.key,length(p.prefix))=p.prefix AND length(NEW.key)>length(p.prefix)) THEN RAISE EXCEPTION 'Plugin KV grant denied'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f32_kv_scope')} BEFORE INSERT OR UPDATE OR DELETE ON ${kv} FOR EACH ROW EXECUTE FUNCTION ${kvGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const installs = escape.tableName('nrj8n_installed_extensions_f32'),
			invocations = escape.tableName('nrj8n_f32_invocations'),
			kv = escape.tableName('nrj8n_f32_kv');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${installs}) OR EXISTS(SELECT 1 FROM ${invocations}) OR EXISTS(SELECT 1 FROM ${kv}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error(
				'Plugin rollback blocked: preserve signed manifest, invocation and KV evidence.',
			);
		for (const t of [invocations, kv, installs]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f32_kv_guard', 'nrj8n_f32_invoke_guard', 'nrj8n_f32_install_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
