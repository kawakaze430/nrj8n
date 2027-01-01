import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nCanvasReview1796655486777 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const sessions = escape.tableName('nrj8n_live_canvas_crdt_f77'),
			locks = escape.tableName('nrj8n_canvas_locks_f77'),
			comments = escape.tableName('nrj8n_canvas_comments_f77');
		await runQuery(`CREATE TABLE ${sessions}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('active','archived')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			workflow_id TEXT GENERATED ALWAYS AS (payload_json->>'workflowId') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),UNIQUE(tenant_id,workflow_id),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['workflowId','documentId','createdBy'])
		)`);
		await runQuery(`CREATE TABLE ${locks}(
			tenant_id TEXT NOT NULL,session_id TEXT NOT NULL,node_id TEXT NOT NULL,actor_id TEXT NOT NULL,client_id TEXT NOT NULL,
			lease_token TEXT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,PRIMARY KEY(tenant_id,session_id,node_id),
			FOREIGN KEY(tenant_id,session_id) REFERENCES ${sessions}(tenant_id,id) ON DELETE RESTRICT
		)`);
		await runQuery(`CREATE TABLE ${comments}(
			tenant_id TEXT NOT NULL,session_id TEXT NOT NULL,id TEXT NOT NULL,node_id TEXT NOT NULL,root_id TEXT NOT NULL,parent_id TEXT,
			author_id TEXT NOT NULL,body TEXT NOT NULL CHECK(char_length(body) BETWEEN 1 AND 1000),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			resolved_at TIMESTAMPTZ,resolved_by TEXT,PRIMARY KEY(tenant_id,session_id,id),UNIQUE(tenant_id,session_id,node_id,id),
			FOREIGN KEY(tenant_id,session_id) REFERENCES ${sessions}(tenant_id,id) ON DELETE RESTRICT,
			FOREIGN KEY(tenant_id,session_id,node_id,root_id) REFERENCES ${comments}(tenant_id,session_id,node_id,id) ON DELETE RESTRICT,
			FOREIGN KEY(tenant_id,session_id,node_id,parent_id) REFERENCES ${comments}(tenant_id,session_id,node_id,id) ON DELETE RESTRICT,
			CHECK((parent_id IS NULL AND root_id=id) OR(parent_id IS NOT NULL AND root_id<>id AND parent_id<>id)),
			CHECK((resolved_at IS NULL)=(resolved_by IS NULL)),CHECK(resolved_at IS NULL OR root_id=id)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f77_thread_recent')} ON ${comments}(tenant_id,session_id,root_id,created_at)`,
		);
		const guard = escape.functionName('nrj8n_f77_comment_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Review comments are immutable'; END IF;
				IF OLD.parent_id IS NOT NULL OR OLD.resolved_at IS NOT NULL OR NEW.resolved_at IS NULL OR NEW.resolved_by IS NULL OR
					(to_jsonb(NEW)-ARRAY['resolved_at','resolved_by']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['resolved_at','resolved_by'])
				THEN RAISE EXCEPTION 'Invalid review comment transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f77_comment_immutable')} BEFORE UPDATE OR DELETE ON ${comments}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
		const sessionGuard = escape.functionName('nrj8n_f77_session_guard');
		await runQuery(`CREATE FUNCTION ${sessionGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Review session history cannot be deleted'; END IF;
				IF OLD.status='archived' OR NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.idempotency_key<>OLD.idempotency_key OR NEW.version<>OLD.version+1 OR
					NEW.payload_json IS DISTINCT FROM OLD.payload_json THEN RAISE EXCEPTION 'Invalid review session transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f77_session_transition')} BEFORE UPDATE OR DELETE ON ${sessions}
			FOR EACH ROW EXECUTE FUNCTION ${sessionGuard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const sessions = escape.tableName('nrj8n_live_canvas_crdt_f77'),
			locks = escape.tableName('nrj8n_canvas_locks_f77'),
			comments = escape.tableName('nrj8n_canvas_comments_f77');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${sessions}) OR EXISTS(SELECT 1 FROM ${comments}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Review rollback blocked: preserve workflow reviews.');
		await runQuery(`DROP TABLE ${comments}`);
		await runQuery(`DROP TABLE ${locks}`);
		await runQuery(`DROP TABLE ${sessions}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f77_comment_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f77_session_guard')}()`);
	}
}
