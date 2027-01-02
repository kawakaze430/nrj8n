import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nTopologyEvidence1796655486778 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const proposals = escape.tableName('nrj8n_topology_advisor_f78'),
			schedules = escape.tableName('nrj8n_f78_schedules');
		await runQuery(`CREATE TABLE ${proposals}(tenant_id TEXT NOT NULL,id UUID NOT NULL,scope_json JSONB NOT NULL,profile_json JSONB NOT NULL,profile_digest CHAR(64) NOT NULL CHECK(profile_digest~'^[a-f0-9]{64}$'),kinds_json JSONB NOT NULL CHECK(jsonb_typeof(kinds_json)='array' AND jsonb_array_length(kinds_json) BETWEEN 1 AND 4),status TEXT NOT NULL CHECK(status IN('queued','telemetry_verified','candidate_registered','shadow_queued','shadow_rejected','shadow_verified','git_preview_queued','preview_open','rejected')),version INTEGER NOT NULL CHECK(version>0),telemetry_json JSONB,candidate_json JSONB,shadow_queue_json JSONB,shadow_json JSONB,summary_json JSONB,preview_json JSONB,created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,id),CHECK((scope_json->>'tenantId'=tenant_id AND scope_json->>'workspaceId' IS NOT NULL AND scope_json->>'workflowId' IS NOT NULL) IS TRUE),
		CHECK(telemetry_json IS NULL OR telemetry_json->'scope'=scope_json),CHECK(candidate_json IS NULL OR (candidate_json->'scope'=scope_json AND candidate_json->>'baselineRevisionDigest'=telemetry_json->>'activeRevisionDigest') IS TRUE),CHECK(shadow_queue_json IS NULL OR (shadow_queue_json->'scope'=scope_json AND shadow_queue_json->>'candidateRevisionDigest'=candidate_json->>'candidateRevisionDigest' AND shadow_queue_json->>'baselineRevisionDigest'=candidate_json->>'baselineRevisionDigest') IS TRUE),
		CHECK((shadow_json IS NULL)=(summary_json IS NULL)),CHECK(shadow_json IS NULL OR (shadow_json->'scope'=scope_json AND shadow_json->>'runId'=shadow_queue_json->>'runId' AND shadow_json->>'nativeEvidenceDigest'=summary_json->>'nativeEvidenceDigest') IS TRUE),
		CHECK(preview_json IS NULL OR (preview_json->'scope'=scope_json AND preview_json->>'shadowEvidenceDigest'=summary_json->>'evidenceDigest' AND (summary_json->>'passes')::boolean) IS TRUE),
		CHECK(status='rejected' OR ((status='queued')=(telemetry_json IS NULL) AND (status IN('queued','telemetry_verified'))=(candidate_json IS NULL) AND (status IN('queued','telemetry_verified','candidate_registered'))=(shadow_queue_json IS NULL) AND (status IN('queued','telemetry_verified','candidate_registered','shadow_queued'))=(summary_json IS NULL) AND (status IN('git_preview_queued','preview_open'))=(preview_json IS NOT NULL))),
		CHECK(status NOT IN('shadow_verified','git_preview_queued','preview_open') OR (summary_json->>'passes'='true') IS TRUE),CHECK(status<>'shadow_rejected' OR (summary_json->>'passes'='false') IS TRUE),CHECK(status<>'git_preview_queued' OR (preview_json->>'status'='queued') IS TRUE),CHECK(status<>'preview_open' OR (preview_json->>'status'='preview_open') IS TRUE))`);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f78_active_workflow')} ON ${proposals}(tenant_id,(scope_json->>'workspaceId'),(scope_json->>'workflowId')) WHERE status IN('queued','telemetry_verified','candidate_registered','shadow_queued','shadow_verified','git_preview_queued','preview_open')`,
		);
		await runQuery(
			`CREATE TABLE ${schedules}(tenant_id TEXT NOT NULL,id UUID NOT NULL,scope_json JSONB NOT NULL,profile_json JSONB NOT NULL,profile_digest CHAR(64) NOT NULL CHECK(profile_digest~'^[a-f0-9]{64}$'),kinds_json JSONB NOT NULL CHECK(jsonb_typeof(kinds_json)='array' AND jsonb_array_length(kinds_json) BETWEEN 1 AND 4),cadence_minutes INTEGER NOT NULL CHECK(cadence_minutes BETWEEN 60 AND 10080),next_due_at TIMESTAMPTZ NOT NULL,enabled BOOLEAN NOT NULL,version INTEGER NOT NULL CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,id),CHECK((scope_json->>'tenantId'=tenant_id AND scope_json->>'workspaceId' IS NOT NULL AND scope_json->>'workflowId' IS NOT NULL) IS TRUE))`,
		);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f78_one_workflow_schedule')} ON ${schedules}(tenant_id,(scope_json->>'workspaceId'),(scope_json->>'workflowId'))`,
		);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f78_schedule_due')} ON ${schedules}(tenant_id,next_due_at) WHERE enabled`,
		);
		const guard = escape.functionName('nrj8n_f78_proposal_guard'),
			scheduleGuard = escape.functionName('nrj8n_f78_schedule_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR NEW.version<>OLD.version+1 OR (to_jsonb(NEW)-'status'-'version'-'telemetry_json'-'candidate_json'-'shadow_queue_json'-'shadow_json'-'summary_json'-'preview_json') IS DISTINCT FROM (to_jsonb(OLD)-'status'-'version'-'telemetry_json'-'candidate_json'-'shadow_queue_json'-'shadow_json'-'summary_json'-'preview_json') THEN RAISE EXCEPTION 'Topology scope or version cannot change'; END IF;
			IF NOT ((OLD.status='queued' AND NEW.status='telemetry_verified') OR (OLD.status='telemetry_verified' AND NEW.status='candidate_registered') OR (OLD.status='candidate_registered' AND NEW.status='shadow_queued') OR (OLD.status='shadow_queued' AND NEW.status IN('shadow_rejected','shadow_verified')) OR (OLD.status='shadow_verified' AND NEW.status IN('git_preview_queued','preview_open')) OR (OLD.status='git_preview_queued' AND NEW.status='preview_open') OR (OLD.status NOT IN('rejected','shadow_rejected') AND NEW.status='rejected')) THEN RAISE EXCEPTION 'Unverified topology transition denied'; END IF;
			IF (OLD.telemetry_json IS NOT NULL AND OLD.telemetry_json IS DISTINCT FROM NEW.telemetry_json) OR (OLD.candidate_json IS NOT NULL AND OLD.candidate_json IS DISTINCT FROM NEW.candidate_json) OR (OLD.shadow_queue_json IS NOT NULL AND OLD.shadow_queue_json IS DISTINCT FROM NEW.shadow_queue_json) OR (OLD.shadow_json IS NOT NULL AND OLD.shadow_json IS DISTINCT FROM NEW.shadow_json) OR (OLD.summary_json IS NOT NULL AND OLD.summary_json IS DISTINCT FROM NEW.summary_json) THEN RAISE EXCEPTION 'Topology measured evidence is immutable'; END IF;
			IF OLD.preview_json IS NOT NULL AND OLD.preview_json IS DISTINCT FROM NEW.preview_json AND NOT (OLD.status='git_preview_queued' AND NEW.status='preview_open' AND OLD.preview_json->>'previewId'=NEW.preview_json->>'previewId' AND (OLD.preview_json-'status'-'repository'-'pullNumber'-'pullUrl'-'headCommit')=(NEW.preview_json-'status'-'repository'-'pullNumber'-'pullUrl'-'headCommit')) THEN RAISE EXCEPTION 'Native Git preview evidence changed'; END IF;
			IF NEW.status='rejected' AND (to_jsonb(NEW)-'status'-'version') IS DISTINCT FROM (to_jsonb(OLD)-'status'-'version') THEN RAISE EXCEPTION 'Rejection cannot rewrite evidence'; END IF;
			RETURN NEW;END;$$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f78_proposal_guard')} BEFORE UPDATE OR DELETE ON ${proposals} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${scheduleGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF TG_OP='DELETE' OR NEW.version<>OLD.version+1 OR (to_jsonb(NEW)-'enabled'-'version'-'next_due_at') IS DISTINCT FROM (to_jsonb(OLD)-'enabled'-'version'-'next_due_at') OR NEW.next_due_at<OLD.next_due_at THEN RAISE EXCEPTION 'Topology schedule scope or due time cannot regress'; END IF; RETURN NEW; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f78_schedule_guard')} BEFORE UPDATE OR DELETE ON ${schedules} FOR EACH ROW EXECUTE FUNCTION ${scheduleGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const p = escape.tableName('nrj8n_topology_advisor_f78'),
			s = escape.tableName('nrj8n_f78_schedules'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${p}) OR EXISTS(SELECT 1 FROM ${s}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error(
				'Topology rollback refused: preserve measured shadow evidence and configured schedules.',
			);
		for (const t of [p, s]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f78_proposal_guard', 'nrj8n_f78_schedule_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
