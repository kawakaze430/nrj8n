import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nMeshRollout1796655486776 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const mesh = escape.tableName('nrj8n_federated_mesh_f76'),
			targets = escape.tableName('nrj8n_federated_mesh_targets_f76');
		await runQuery(`CREATE TABLE ${mesh}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			payload JSONB NOT NULL,created_by TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),
			CHECK(jsonb_typeof(payload)='object' AND payload ?& ARRAY['agencyId','createdBy','template','targetWorkspaceIds','targetCount',
				'syncedWorkspaceCount','requestDigest','targetPlanDigest','meshStatus','completedLatencyMs','billingPassThroughEnabled'] AND
				payload->>'createdBy'=created_by AND payload->'template'->>'ownerTenantId'=tenant_id AND
				payload->>'requestDigest'~'^[a-f0-9]{64}$' AND payload->>'targetPlanDigest'~'^[a-f0-9]{64}$' AND
				(payload->>'targetCount')::integer BETWEEN 1 AND 200 AND jsonb_array_length(payload->'targetWorkspaceIds')=(payload->>'targetCount')::integer AND
				(payload->>'syncedWorkspaceCount')::integer BETWEEN 0 AND (payload->>'targetCount')::integer AND
				payload->>'meshStatus' IN('rolling_out','degraded','synced','archived') AND
				((payload->>'meshStatus' IN('synced','archived'))=((payload->>'syncedWorkspaceCount')::integer=(payload->>'targetCount')::integer)) AND
				((payload->>'meshStatus' IN('synced','archived'))=(payload->'completedLatencyMs'<>'null'::jsonb)))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f76_mesh_recent')} ON ${mesh}(tenant_id,updated_at DESC)`,
		);
		await runQuery(`CREATE TABLE ${targets}(
			id TEXT PRIMARY KEY,agency_tenant_id TEXT NOT NULL,mesh_id TEXT NOT NULL,target_tenant_id TEXT NOT NULL,workspace_id TEXT NOT NULL,
			template_slug TEXT NOT NULL,grant_id TEXT NOT NULL,grant_version TEXT NOT NULL,expected_current_version TEXT,
			expected_current_digest CHAR(64) CHECK(expected_current_digest~'^[a-f0-9]{64}$'),billing_agreement_ref TEXT,
			status TEXT NOT NULL CHECK(status IN('queued','synced')),attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
			receipt_digest CHAR(64) CHECK(receipt_digest~'^[a-f0-9]{64}$'),applied_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(agency_tenant_id,mesh_id,workspace_id),FOREIGN KEY(agency_tenant_id,mesh_id) REFERENCES ${mesh}(tenant_id,id) ON DELETE RESTRICT,
			CHECK(agency_tenant_id<>target_tenant_id),CHECK((expected_current_version IS NULL)=(expected_current_digest IS NULL)),
			CHECK((status='queued' AND receipt_digest IS NULL AND applied_at IS NULL) OR
				(status='synced' AND receipt_digest IS NOT NULL AND applied_at IS NOT NULL AND attempts>0))
		)`);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f76_one_pending_target')} ON ${targets}(target_tenant_id,workspace_id,template_slug) WHERE status='queued'`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f76_target_mesh')} ON ${targets}(agency_tenant_id,mesh_id,status)`,
		);
		const guard = escape.functionName('nrj8n_f76_target_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Mesh target history is immutable'; END IF;
				IF TG_OP='INSERT' THEN
					IF NEW.status<>'queued' OR NOT EXISTS(SELECT 1 FROM ${mesh} m WHERE m.tenant_id=NEW.agency_tenant_id AND m.id=NEW.mesh_id AND
						m.payload->'targetWorkspaceIds' ? NEW.workspace_id AND m.payload->'template'->>'slug'=NEW.template_slug AND
						((m.payload->>'billingPassThroughEnabled')::boolean=FALSE OR NEW.billing_agreement_ref IS NOT NULL)) THEN
						RAISE EXCEPTION 'Target not in authorized rollout'; END IF;
					RETURN NEW;
				END IF;
				IF OLD.status='synced' OR NEW.attempts<>OLD.attempts+1 OR
					(to_jsonb(NEW)-ARRAY['status','attempts','receipt_digest','applied_at']) IS DISTINCT FROM
					(to_jsonb(OLD)-ARRAY['status','attempts','receipt_digest','applied_at']) THEN
					RAISE EXCEPTION 'Mesh target identity or receipt transition invalid'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f76_target_guard')} BEFORE INSERT OR UPDATE OR DELETE ON ${targets}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
		const meshGuard = escape.functionName('nrj8n_f76_mesh_guard');
		await runQuery(`CREATE FUNCTION ${meshGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Mesh rollout history is immutable'; END IF;
				IF OLD.payload->>'meshStatus'='archived' OR (OLD.payload->>'meshStatus'='synced' AND NEW.payload->>'meshStatus'<>'archived') OR
					NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.created_by IS DISTINCT FROM OLD.created_by OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR NEW.version<>OLD.version+1 OR
					(NEW.payload-ARRAY['syncedWorkspaceCount','meshStatus','completedLatencyMs','degradedFallbackUsed','cloudEvent']) IS DISTINCT FROM
					(OLD.payload-ARRAY['syncedWorkspaceCount','meshStatus','completedLatencyMs','degradedFallbackUsed','cloudEvent']) OR
					(NEW.payload->>'syncedWorkspaceCount')::integer <> (SELECT count(*) FROM ${targets} t WHERE t.agency_tenant_id=OLD.tenant_id AND t.mesh_id=OLD.id AND t.status='synced') THEN
					RAISE EXCEPTION 'Mesh rollout immutable identity or receipt count invalid'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f76_mesh_immutable')} BEFORE UPDATE OR DELETE ON ${mesh}
			FOR EACH ROW EXECUTE FUNCTION ${meshGuard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const mesh = escape.tableName('nrj8n_federated_mesh_f76'),
			targets = escape.tableName('nrj8n_federated_mesh_targets_f76');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${mesh}) OR EXISTS(SELECT 1 FROM ${targets}) AS has_data`,
		);
		const data: unknown = rows[0]?.has_data;
		if (typeof data !== 'boolean' || data)
			throw new Error('Mesh rollback blocked: preserve target receipts.');
		await runQuery(`DROP TABLE ${targets}`);
		await runQuery(`DROP TABLE ${mesh}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f76_target_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f76_mesh_guard')}()`);
	}
}
