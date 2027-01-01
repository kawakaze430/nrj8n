import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nGraphSnapshot1796655486728 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_graph_sync_entities_f28');
		await runQuery(`CREATE TABLE ${table} (
			id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),payload JSONB NOT NULL,
			created_by TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,idempotency_key),
			CHECK(jsonb_typeof(payload)='object' AND payload ?& ARRAY['graphNamespace','seedEntityId','createdBy','requestDigest',
				'entities','edges','maxHops','queryMode','queryLatencyMs','slaTargetMet','degradedFallbackUsed','subgraphDigestSha256'] AND
				payload->>'createdBy'=created_by AND payload->>'requestDigest' ~ '^[a-f0-9]{64}$' AND
				payload->>'subgraphDigestSha256' ~ '^[a-f0-9]{64}$' AND
				jsonb_array_length(payload->'entities') BETWEEN 1 AND 200 AND jsonb_array_length(payload->'edges')<=500 AND
				(payload->>'maxHops')::integer BETWEEN 1 AND 3 AND (payload->>'queryLatencyMs')::numeric>=0 AND
				payload->>'queryMode' IN ('local-1hop-fallback','hybrid-multi-hop') AND
				(payload->>'queryMode'<>'local-1hop-fallback' OR (payload->'slaTargetMet'='null'::jsonb AND payload->'degradedFallbackUsed'='true'::jsonb)))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f28_tenant_updated')} ON ${table}(tenant_id,updated_at DESC)`,
		);
		const guard = escape.functionName('nrj8n_f28_snapshot_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Graph snapshot history is immutable'; END IF;
				IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR NEW.created_by IS DISTINCT FROM OLD.created_by OR
					NEW.version<>OLD.version+1 OR NEW.payload->>'requestDigest' IS DISTINCT FROM OLD.payload->>'requestDigest' OR
					NEW.payload->>'graphNamespace' IS DISTINCT FROM OLD.payload->>'graphNamespace' OR
					NEW.payload->>'seedEntityId' IS DISTINCT FROM OLD.payload->>'seedEntityId' OR
					NEW.payload->'rejectCycles' IS DISTINCT FROM OLD.payload->'rejectCycles' THEN
					RAISE EXCEPTION 'Graph immutable identity changed';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f28_snapshot_immutable')} BEFORE UPDATE OR DELETE ON ${table}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_graph_sync_entities_f28');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		const data: unknown = rows[0]?.has_data;
		if (typeof data !== 'boolean' || data)
			throw new Error('Graph rollback blocked: preserve graph snapshots first.');
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f28_snapshot_guard')}()`);
	}
}
