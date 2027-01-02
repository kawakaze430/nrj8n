import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nSovereignRelease1796655486731 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const releases = escape.tableName('nrj8n_deployment_release_meta_f31');
		await runQuery(`CREATE TABLE ${releases}(
			tenant_id TEXT NOT NULL,id UUID NOT NULL,workspace_id TEXT NOT NULL,bundle_ref TEXT NOT NULL,target_ref TEXT NOT NULL,
			manifest_json JSONB NOT NULL,manifest_digest CHAR(64) NOT NULL CHECK(manifest_digest~'^[a-f0-9]{64}$'),signature CHAR(128) NOT NULL CHECK(signature~'^[a-f0-9]{128}$'),signer_key_id TEXT NOT NULL,
			target_json JSONB NOT NULL,target_digest CHAR(64) NOT NULL CHECK(target_digest~'^[a-f0-9]{64}$'),state TEXT NOT NULL CHECK(state IN('queued','verified','reconcile_pending','reconciled')),version INTEGER NOT NULL,proof_json JSONB,expected_revision CHAR(40) CHECK(expected_revision~'^[a-f0-9]{40}$'),
			receipt_json JSONB,receipt_signature CHAR(128) CHECK(receipt_signature~'^[a-f0-9]{128}$'),PRIMARY KEY(tenant_id,id),
			CHECK((manifest_json->>'tenantId'=tenant_id AND manifest_json->>'workspaceId'=workspace_id AND target_json->>'tenantId'=tenant_id AND target_json->>'workspaceId'=workspace_id AND target_json->>'targetRef'=target_ref AND target_json->>'localRegistryOnly'='true' AND manifest_json->>'namespace'=target_json->>'namespace' AND manifest_json->>'registry'=target_json->>'registry') IS TRUE),
			CHECK((state='queued' AND version=1 AND proof_json IS NULL AND expected_revision IS NULL AND receipt_json IS NULL)
			 OR (state='verified' AND version=2 AND proof_json IS NOT NULL AND expected_revision IS NULL AND receipt_json IS NULL)
			 OR (state='reconcile_pending' AND version=3 AND proof_json IS NOT NULL AND receipt_json IS NULL)
			 OR (state='reconciled' AND version=4 AND proof_json IS NOT NULL AND receipt_json IS NOT NULL)),
			CHECK(proof_json IS NULL OR (proof_json->>'manifestDigest'=manifest_digest AND (proof_json->>'files')::integer>0 AND (proof_json->>'bytes')::bigint>=0 AND (proof_json->>'imageCount')::integer=2) IS TRUE),
			CHECK((receipt_json IS NULL)=(receipt_signature IS NULL)),
			CHECK(receipt_json IS NULL OR (receipt_json->>'tenantId'=tenant_id AND receipt_json->>'workspaceId'=workspace_id AND receipt_json->>'releaseId'=id::text AND receipt_json->>'targetRef'=target_ref AND receipt_json->>'clusterRef'=target_json->>'clusterRef' AND receipt_json->>'manifestDigest'=manifest_digest AND receipt_json->>'gitRevision'=manifest_json->>'gitRevision' AND (receipt_json->>'expectedRevision') IS NOT DISTINCT FROM expected_revision AND receipt_json->>'localRegistryOnly'='true' AND receipt_json->>'networkPolicyEnforced'='true' AND receipt_json->>'ready'='true') IS TRUE)
		)`);
		const guard = escape.functionName('nrj8n_f31_release_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR NEW.version<>OLD.version+1 OR ROW(NEW.tenant_id,NEW.id,NEW.workspace_id,NEW.bundle_ref,NEW.target_ref,NEW.manifest_json,NEW.manifest_digest,NEW.signature,NEW.signer_key_id,NEW.target_json,NEW.target_digest) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.workspace_id,OLD.bundle_ref,OLD.target_ref,OLD.manifest_json,OLD.manifest_digest,OLD.signature,OLD.signer_key_id,OLD.target_json,OLD.target_digest)
				OR NOT ((OLD.state='queued' AND NEW.state='verified') OR (OLD.state='verified' AND NEW.state='reconcile_pending' AND NEW.proof_json IS NOT DISTINCT FROM OLD.proof_json) OR (OLD.state='reconcile_pending' AND NEW.state='reconciled' AND ROW(NEW.proof_json,NEW.expected_revision) IS NOT DISTINCT FROM ROW(OLD.proof_json,OLD.expected_revision))) THEN RAISE EXCEPTION 'Invalid immutable release transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f31_release_transition')} BEFORE UPDATE OR DELETE ON ${releases} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const releases = escape.tableName('nrj8n_deployment_release_meta_f31');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${releases}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Sovereign rollback blocked: preserve signed release evidence.');
		await runQuery(`DROP TABLE ${releases}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f31_release_guard')}()`);
	}
}
