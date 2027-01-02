import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nRunbookRevisions1796655486773 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const revisions = escape.tableName('nrj8n_workflow_runbook_f73'),
			heads = escape.tableName('nrj8n_runbook_heads_f73');
		await runQuery(`CREATE TABLE ${revisions}(
			id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,revision_ref TEXT NOT NULL,
			sequence BIGINT NOT NULL CHECK(sequence BETWEEN 1 AND 9007199254740991),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			payload_json JSONB NOT NULL,runbook_digest CHAR(64) NOT NULL CHECK(runbook_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('generated','published','archived')),receipt_json JSONB,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,workflow_id,revision_ref),UNIQUE(tenant_id,workflow_id,sequence),UNIQUE(tenant_id,workflow_id,sequence,id),
			CHECK((payload_json->>'workflowId'=workflow_id AND payload_json->>'revisionRef'=revision_ref AND (payload_json->>'sequence')::bigint=sequence AND
				payload_json->>'runbookDigestSha256'=runbook_digest AND payload_json ?& ARRAY['sourceDigest','markdownRunbook','mermaidDiagram','nodeCount','edgeCount','cycleDetected']) IS TRUE),
			CHECK(((status='generated' AND receipt_json IS NULL) OR(status IN('published','archived') AND jsonb_typeof(receipt_json)='object' AND receipt_json->>'runbookDigest'=runbook_digest AND
				receipt_json->>'tenantId'=tenant_id AND receipt_json->>'workflowId'=workflow_id AND receipt_json->>'revisionRef'=revision_ref AND
				(receipt_json->>'sequence')::bigint=sequence AND (receipt_json->>'accepted')::boolean AND receipt_json->>'pdfDigest'~'^[a-f0-9]{64}$')) IS TRUE)
		)`);
		await runQuery(`CREATE TABLE ${heads}(
			tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,latest_sequence BIGINT NOT NULL CHECK(latest_sequence>=0),current_id CHAR(64),
			PRIMARY KEY(tenant_id,workflow_id),FOREIGN KEY(tenant_id,workflow_id,latest_sequence,current_id) REFERENCES ${revisions}(tenant_id,workflow_id,sequence,id),
			CHECK((latest_sequence=0)=(current_id IS NULL))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f73_revision_recent')} ON ${revisions}(tenant_id,workflow_id,sequence DESC)`,
		);
		const guard = escape.functionName('nrj8n_f73_runbook_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Runbook revision history is immutable'; END IF;
			IF NEW.version<>OLD.version+1 OR
				(to_jsonb(NEW)-ARRAY['status','version','receipt_json','updated_at']) IS DISTINCT FROM
				(to_jsonb(OLD)-ARRAY['status','version','receipt_json','updated_at']) OR
				(OLD.status='generated' AND NEW.status<>'published') OR
				(OLD.status='published' AND (NEW.status<>'archived' OR NEW.receipt_json IS DISTINCT FROM OLD.receipt_json)) OR
				OLD.status='archived' THEN RAISE EXCEPTION 'Invalid runbook evidence transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f73_runbook_immutable')} BEFORE UPDATE OR DELETE ON ${revisions} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const revisions = escape.tableName('nrj8n_workflow_runbook_f73'),
			heads = escape.tableName('nrj8n_runbook_heads_f73');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${revisions}) OR EXISTS(SELECT 1 FROM ${heads}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Runbook rollback blocked: preserve revision artifacts.');
		await runQuery(`DROP TABLE ${heads}`);
		await runQuery(`DROP TABLE ${revisions}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f73_runbook_guard')}()`);
	}
}
