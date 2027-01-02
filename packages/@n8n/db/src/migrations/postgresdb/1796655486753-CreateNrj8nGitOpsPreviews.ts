import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nGitOpsPreviews1796655486753 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const previews = escape.tableName('nrj8n_gitops_workflow_branches_f53'),
			imports = escape.tableName('nrj8n_f53_imports');
		await runQuery(`CREATE TABLE ${previews}(tenant_id TEXT NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,workspace_id TEXT NOT NULL,workflow_id TEXT NOT NULL,profile_ref TEXT NOT NULL,profile_json JSONB NOT NULL,profile_digest CHAR(64) NOT NULL CHECK(profile_digest~'^[a-f0-9]{64}$'),base_revision_digest CHAR(64) NOT NULL CHECK(base_revision_digest~'^[a-f0-9]{64}$'),target_revision_digest CHAR(64) NOT NULL CHECK(target_revision_digest~'^[a-f0-9]{64}$'),target_revision_id TEXT NOT NULL,intent_json JSONB NOT NULL,operation_id CHAR(64) NOT NULL CHECK(operation_id~'^[a-f0-9]{64}$'),diff_json JSONB NOT NULL,status TEXT NOT NULL CHECK(status IN('queued','preview_open','promotion_requested','promotion_queued')),version INTEGER NOT NULL CHECK(version>0),receipt_json JSONB,review_json JSONB,expected_active_digest CHAR(64) CHECK(expected_active_digest~'^[a-f0-9]{64}$'),promotion_requested_by TEXT,promotion_json JSONB,PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,operation_id),
		CHECK((intent_json->>'operationId'=operation_id AND intent_json->>'repository'=profile_json->>'repository' AND intent_json->>'baseBranch'=profile_json->>'baseBranch' AND intent_json->>'format'=profile_json->>'format' AND intent_json->>'artifactPath'=profile_json->>'artifactPath') IS TRUE),
		CHECK((status='queued')=(receipt_json IS NULL)),CHECK((status IN('promotion_requested','promotion_queued'))=(review_json IS NOT NULL)),CHECK((review_json IS NULL)=(promotion_requested_by IS NULL)),CHECK((status='promotion_queued')=(promotion_json IS NOT NULL)),
		CHECK(receipt_json IS NULL OR (receipt_json->>'operationId'=operation_id AND receipt_json->>'repository'=intent_json->>'repository' AND receipt_json->>'baseCommit'=intent_json->>'baseCommit' AND receipt_json->>'previewBranch'=intent_json->>'previewBranch' AND receipt_json->>'artifactDigest'=intent_json->>'artifactDigest') IS TRUE),
		CHECK(review_json IS NULL OR (review_json->>'headCommit'=receipt_json->>'headCommit' AND review_json->>'artifactDigest'=intent_json->>'artifactDigest' AND review_json->>'baseCommit'=intent_json->>'baseCommit' AND (review_json->>'approved')::boolean) IS TRUE),
		CHECK(promotion_json IS NULL OR (promotion_json->>'status'='queued' AND promotion_json->>'revisionDigest'=target_revision_digest) IS TRUE))`);
		await runQuery(
			`CREATE TABLE ${imports}(tenant_id TEXT NOT NULL,preview_id UUID NOT NULL,source_commit CHAR(40) NOT NULL CHECK(source_commit~'^[a-f0-9]{40}$'),artifact_digest CHAR(64) NOT NULL CHECK(artifact_digest~'^[a-f0-9]{64}$'),canonical_revision_id TEXT NOT NULL,canonical_revision_digest CHAR(64) NOT NULL CHECK(canonical_revision_digest~'^[a-f0-9]{64}$'),content_digest CHAR(64) NOT NULL CHECK(content_digest~'^[a-f0-9]{64}$'),PRIMARY KEY(tenant_id,preview_id,source_commit),FOREIGN KEY(tenant_id,preview_id) REFERENCES ${previews}(tenant_id,id))`,
		);
		const guard = escape.functionName('nrj8n_f53_preview_guard'),
			immutable = escape.functionName('nrj8n_f53_import_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR NEW.version<>OLD.version+1 OR (to_jsonb(NEW)-'status'-'version'-'receipt_json'-'review_json'-'expected_active_digest'-'promotion_requested_by'-'promotion_json') IS DISTINCT FROM (to_jsonb(OLD)-'status'-'version'-'receipt_json'-'review_json'-'expected_active_digest'-'promotion_requested_by'-'promotion_json') OR NOT ((OLD.status='queued' AND NEW.status='preview_open') OR (OLD.status='preview_open' AND NEW.status='promotion_requested') OR (OLD.status='promotion_requested' AND NEW.status='promotion_queued')) OR (OLD.receipt_json IS NOT NULL AND OLD.receipt_json IS DISTINCT FROM NEW.receipt_json) OR (OLD.review_json IS NOT NULL AND ROW(OLD.review_json,OLD.expected_active_digest,OLD.promotion_requested_by) IS DISTINCT FROM ROW(NEW.review_json,NEW.expected_active_digest,NEW.promotion_requested_by)) THEN RAISE EXCEPTION 'GitOps preview evidence immutable or transition denied'; END IF;RETURN NEW;END;$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f53_preview_transition')} BEFORE UPDATE OR DELETE ON ${previews} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'GitOps imported revision evidence immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f53_import_immutable')} BEFORE UPDATE OR DELETE ON ${imports} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const previews = escape.tableName('nrj8n_gitops_workflow_branches_f53'),
			imports = escape.tableName('nrj8n_f53_imports');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${previews}) OR EXISTS(SELECT 1 FROM ${imports}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error(
				'GitOps rollback blocked: preserve preview and canonical promotion evidence.',
			);
		for (const table of [imports, previews]) await runQuery(`DROP TABLE ${table}`);
		for (const f of ['nrj8n_f53_import_guard', 'nrj8n_f53_preview_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
