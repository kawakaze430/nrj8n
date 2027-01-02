import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nGitOpsRevisions1796655486705 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const revisions = escape.tableName('nrj8n_core_f05_state_f05');
		const branches = escape.tableName('nrj8n_gitops_branch_heads_f05');
		const envs = escape.tableName('nrj8n_gitops_env_heads_f05');
		const promotions = escape.tableName('nrj8n_gitops_promotions_f05');
		await runQuery(`CREATE TABLE ${revisions}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status='draft'),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version=1),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			workflow_id TEXT GENERATED ALWAYS AS (payload_json->>'workflowId') STORED NOT NULL,
			branch TEXT GENERATED ALWAYS AS (payload_json->>'branch') STORED NOT NULL,
			semver TEXT GENERATED ALWAYS AS (payload_json->>'semver') STORED NOT NULL,
			revision_digest TEXT GENERATED ALWAYS AS (payload_json->>'revisionDigest') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,workflow_id,branch,semver),UNIQUE(tenant_id,workflow_id,revision_digest),
			UNIQUE(tenant_id,id,workflow_id,revision_digest),
			CHECK(revision_digest~'^[a-f0-9]{64}$'),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['manifest','workflowId','branch','semver','parentDigest',
				'contentDigest','revisionDigest','commitSignatureHex','requestDigest','policyEvidence','policyVerified','encryptedDefinition','createdBy'] AND
				NOT(payload_json ? 'workflowDefinition') AND
				payload_json->>'contentDigest'~'^[a-f0-9]{64}$' AND payload_json->>'parentDigest'~'^[a-f0-9]{64}$' AND
				payload_json->>'requestDigest'~'^[a-f0-9]{64}$' AND payload_json->>'commitSignatureHex'~'^[a-f0-9]{128}$' AND
				payload_json->'manifest'->>'tenantId'=tenant_id AND payload_json->'manifest'->>'workflowId'=workflow_id AND
				payload_json->'manifest'->>'branch'=branch AND payload_json->'manifest'->>'semver'=semver AND
				payload_json->'encryptedDefinition'->>'alg'='AES-256-GCM' AND payload_json->'policyVerified'='true'::jsonb)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f05_revision_recent')} ON ${revisions}(tenant_id,updated_at DESC)`,
		);
		await runQuery(`CREATE TABLE ${branches} (
			tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,branch TEXT NOT NULL,revision_digest TEXT,
			PRIMARY KEY(tenant_id,workflow_id,branch),
			FOREIGN KEY(tenant_id,workflow_id,revision_digest) REFERENCES ${revisions}(tenant_id,workflow_id,revision_digest) ON DELETE RESTRICT
		)`);
		await runQuery(`CREATE TABLE ${promotions} (
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,environment TEXT NOT NULL CHECK(environment IN('staging','production')),
			action TEXT NOT NULL CHECK(action IN('promote','rollback')),revision_id TEXT NOT NULL,revision_digest TEXT NOT NULL,
			expected_active_digest TEXT,requested_by TEXT NOT NULL,policy_digest CHAR(64) NOT NULL CHECK(policy_digest~'^[a-f0-9]{64}$'),
			governance_json JSONB CHECK(governance_json IS NULL OR jsonb_typeof(governance_json)='object'),status TEXT NOT NULL CHECK(status IN('queued','applied')),receipt_digest CHAR(64) CHECK(receipt_digest~'^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),applied_at TIMESTAMPTZ,
			UNIQUE(tenant_id,workflow_id,environment,id),
			FOREIGN KEY(tenant_id,revision_id,workflow_id,revision_digest) REFERENCES ${revisions}(tenant_id,id,workflow_id,revision_digest) ON DELETE RESTRICT,
			FOREIGN KEY(tenant_id,workflow_id,expected_active_digest) REFERENCES ${revisions}(tenant_id,workflow_id,revision_digest) ON DELETE RESTRICT,
			CHECK((status='applied' AND receipt_digest IS NOT NULL AND applied_at IS NOT NULL) OR
				(status='queued' AND receipt_digest IS NULL AND applied_at IS NULL))
		)`);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f05_pending_env')} ON ${promotions}(tenant_id,workflow_id,environment) WHERE status='queued'`,
		);
		await runQuery(`CREATE TABLE ${envs} (
			tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,environment TEXT NOT NULL CHECK(environment IN('staging','production')),
			revision_digest TEXT,pending_promotion_id TEXT,PRIMARY KEY(tenant_id,workflow_id,environment),
			FOREIGN KEY(tenant_id,workflow_id,revision_digest) REFERENCES ${revisions}(tenant_id,workflow_id,revision_digest) ON DELETE RESTRICT,
			FOREIGN KEY(tenant_id,workflow_id,environment,pending_promotion_id) REFERENCES ${promotions}(tenant_id,workflow_id,environment,id) ON DELETE RESTRICT
		)`);
		const revisionGuard = escape.functionName('nrj8n_f05_revision_guard');
		await runQuery(`CREATE FUNCTION ${revisionGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'Signed GitOps revision is immutable'; END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f05_revision_immutable')} BEFORE UPDATE OR DELETE ON ${revisions}
			FOR EACH ROW EXECUTE FUNCTION ${revisionGuard}()`);
		const promotionGuard = escape.functionName('nrj8n_f05_promotion_guard');
		await runQuery(`CREATE FUNCTION ${promotionGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'GitOps promotion history is immutable'; END IF;
				IF OLD.status<>'queued' OR NEW.status<>'applied' OR
					(to_jsonb(NEW)-ARRAY['status','receipt_digest','applied_at']) IS DISTINCT FROM
					(to_jsonb(OLD)-ARRAY['status','receipt_digest','applied_at']) THEN RAISE EXCEPTION 'GitOps promotion identity invalid'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f05_promotion_immutable')} BEFORE UPDATE OR DELETE ON ${promotions}
			FOR EACH ROW EXECUTE FUNCTION ${promotionGuard}()`);
		// Environment head may advance only from an applied promotion receipt
		// matching its exact previous revision. Mark promotion applied before CAS.
		const envGuard = escape.functionName('nrj8n_f05_env_guard');
		await runQuery(`CREATE FUNCTION ${envGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'GitOps environment history cannot be deleted'; END IF;
				IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.workflow_id IS DISTINCT FROM OLD.workflow_id OR NEW.environment IS DISTINCT FROM OLD.environment THEN
					RAISE EXCEPTION 'GitOps environment identity changed';
				END IF;
				IF NEW.revision_digest IS NOT DISTINCT FROM OLD.revision_digest THEN
					IF OLD.pending_promotion_id IS NOT NULL AND NEW.pending_promotion_id IS DISTINCT FROM OLD.pending_promotion_id THEN
						RAISE EXCEPTION 'GitOps pending promotion cannot be cleared without applied receipt'; END IF;
					IF NEW.pending_promotion_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM ${promotions} p WHERE p.id=NEW.pending_promotion_id
						AND p.tenant_id=OLD.tenant_id AND p.workflow_id=OLD.workflow_id AND p.environment=OLD.environment AND p.status='queued'
						AND p.expected_active_digest IS NOT DISTINCT FROM OLD.revision_digest) THEN
						RAISE EXCEPTION 'GitOps pending promotion does not match current environment'; END IF;
				END IF;
				IF NEW.revision_digest IS DISTINCT FROM OLD.revision_digest THEN
					IF NEW.pending_promotion_id IS NOT NULL OR OLD.pending_promotion_id IS NULL OR NOT EXISTS(
						SELECT 1 FROM ${promotions} p WHERE p.id=OLD.pending_promotion_id AND p.tenant_id=OLD.tenant_id AND p.workflow_id=OLD.workflow_id
						AND p.environment=OLD.environment AND p.status='applied' AND p.revision_digest=NEW.revision_digest
						AND p.expected_active_digest IS NOT DISTINCT FROM OLD.revision_digest
					) THEN RAISE EXCEPTION 'GitOps environment requires verified deployment receipt'; END IF;
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f05_environment_guard')} BEFORE UPDATE OR DELETE ON ${envs}
			FOR EACH ROW EXECUTE FUNCTION ${envGuard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const revisions = escape.tableName('nrj8n_core_f05_state_f05');
		const branches = escape.tableName('nrj8n_gitops_branch_heads_f05');
		const envs = escape.tableName('nrj8n_gitops_env_heads_f05');
		const promotions = escape.tableName('nrj8n_gitops_promotions_f05');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${revisions}) OR EXISTS(SELECT 1 FROM ${promotions}) AS has_data`,
		);
		const data: unknown = rows[0]?.has_data;
		if (typeof data !== 'boolean' || data)
			throw new Error('GitOps rollback blocked: preserve signed release and promotion history.');
		await runQuery(`DROP TABLE ${envs}`);
		await runQuery(`DROP TABLE ${promotions}`);
		await runQuery(`DROP TABLE ${branches}`);
		await runQuery(`DROP TABLE ${revisions}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f05_env_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f05_promotion_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f05_revision_guard')}()`);
	}
}
