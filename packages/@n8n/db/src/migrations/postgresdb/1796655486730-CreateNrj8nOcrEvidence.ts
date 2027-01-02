import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nOcrEvidence1796655486730 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const jobs = escape.tableName('nrj8n_ocr_extraction_jobs_f30'),
			pages = escape.tableName('nrj8n_f30_pages'),
			reviews = escape.tableName('nrj8n_f30_reviews');
		await runQuery(`CREATE TABLE ${jobs}(tenant_id TEXT NOT NULL,id UUID NOT NULL,workspace_id TEXT NOT NULL,attachment_json JSONB NOT NULL,attachment_digest CHAR(64) NOT NULL CHECK(attachment_digest~'^[a-f0-9]{64}$'),PRIMARY KEY(tenant_id,id),
			CHECK((attachment_json->>'tenantId'=tenant_id AND attachment_json->>'workspaceId'=workspace_id AND jsonb_typeof(attachment_json->'pages')='array' AND jsonb_array_length(attachment_json->'pages') BETWEEN 1 AND 500) IS TRUE))`);
		await runQuery(`CREATE TABLE ${pages}(tenant_id TEXT NOT NULL,job_id UUID NOT NULL,page INTEGER NOT NULL CHECK(page BETWEEN 1 AND 500),result_json JSONB NOT NULL,result_digest CHAR(64) NOT NULL CHECK(result_digest~'^[a-f0-9]{64}$'),review_status TEXT NOT NULL CHECK(review_status IN('pending','quarantined')),
			PRIMARY KEY(tenant_id,job_id,page),UNIQUE(tenant_id,job_id,page,result_digest),FOREIGN KEY(tenant_id,job_id) REFERENCES ${jobs}(tenant_id,id),
			CHECK(((result_json->>'page')::integer=page AND result_json->>'reviewStatus'=review_status AND result_json->>'executedEngine' IN('tesseract-cpu','paddle-ocr','surya-layout','minicpm-v') AND (result_json->>'confidence')::double precision BETWEEN 0 AND 1 AND (result_json->>'msPerPage')::double precision>0 AND jsonb_typeof(result_json->'words')='array' AND jsonb_array_length(result_json->'words')<=5000) IS TRUE))`);
		await runQuery(`CREATE TABLE ${reviews}(tenant_id TEXT NOT NULL,job_id UUID NOT NULL,page INTEGER NOT NULL,id UUID NOT NULL,actor_id TEXT NOT NULL,result_digest CHAR(64) NOT NULL,decision TEXT NOT NULL CHECK(decision IN('verified','quarantined')),correction_ref TEXT,correction_digest CHAR(64) CHECK(correction_digest~'^[a-f0-9]{64}$'),created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
			PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,job_id,page,result_digest) REFERENCES ${pages}(tenant_id,job_id,page,result_digest),CHECK((correction_ref IS NULL)=(correction_digest IS NULL)))`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f30_review_latest_idx')} ON ${reviews}(tenant_id,job_id,page,created_at DESC,id DESC)`,
		);
		const immutable = escape.functionName('nrj8n_f30_immutable'),
			pageGuard = escape.functionName('nrj8n_f30_page_scope');
		await runQuery(
			`CREATE FUNCTION ${immutable}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'OCR extraction and review evidence is immutable'; END; $$`,
		);
		for (const [name, t] of [
			['jobs', jobs],
			['pages', pages],
			['reviews', reviews],
		])
			await runQuery(
				`CREATE TRIGGER ${escape.triggerName('nrj8n_f30_' + name + '_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${immutable}()`,
			);
		await runQuery(`CREATE FUNCTION ${pageGuard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF NOT EXISTS(SELECT 1 FROM ${jobs} WHERE tenant_id=NEW.tenant_id AND id=NEW.job_id AND (attachment_json->'pages'->(NEW.page-1)->>'page')::integer=NEW.page AND attachment_json->'pages'->(NEW.page-1)->>'rasterDigest'=NEW.result_json->>'rasterDigest') THEN RAISE EXCEPTION 'OCR page raster scope mismatch'; END IF;RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f30_page_scope')} BEFORE INSERT ON ${pages} FOR EACH ROW EXECUTE FUNCTION ${pageGuard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const jobs = escape.tableName('nrj8n_ocr_extraction_jobs_f30'),
			pages = escape.tableName('nrj8n_f30_pages'),
			reviews = escape.tableName('nrj8n_f30_reviews');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${jobs}) OR EXISTS(SELECT 1 FROM ${pages}) OR EXISTS(SELECT 1 FROM ${reviews}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('OCR rollback blocked: preserve attachment and extraction review evidence.');
		for (const t of [reviews, pages, jobs]) await runQuery(`DROP TABLE ${t}`);
		for (const f of ['nrj8n_f30_page_scope', 'nrj8n_f30_immutable'])
			await runQuery(`DROP FUNCTION ${escape.functionName(f)}()`);
	}
}
