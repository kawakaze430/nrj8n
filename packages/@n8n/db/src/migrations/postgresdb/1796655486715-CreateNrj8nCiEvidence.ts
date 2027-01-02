import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nCiEvidence1796655486715 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_ci_evidence_f15');
		await runQuery(`CREATE TABLE ${t}(
			id UUID PRIMARY KEY,tenant_id TEXT NOT NULL,repository_ref TEXT NOT NULL,head_sha CHAR(40) NOT NULL CHECK(head_sha~'^[a-f0-9]{40}$'),
			run_id TEXT NOT NULL,attempt INTEGER NOT NULL CHECK(attempt>0),policy_json JSONB NOT NULL,eval_json JSONB NOT NULL,evidence_json JSONB NOT NULL,
			evidence_signature CHAR(128) NOT NULL CHECK(evidence_signature~'^[a-f0-9]{128}$'),evidence_digest CHAR(64) NOT NULL CHECK(evidence_digest~'^[a-f0-9]{64}$'),
			archived BOOLEAN NOT NULL DEFAULT false,version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			CHECK((evidence_json->>'tenantId'=tenant_id AND evidence_json->>'repositoryRef'=repository_ref AND evidence_json->>'headSha'=head_sha AND evidence_json->>'runId'=run_id AND (evidence_json->>'attempt')::int=attempt) IS TRUE),
			CHECK((eval_json->>'status' IN('passed','failed','pending') AND (eval_json->>'gatePassed'='true')=(eval_json->>'status'='passed')) IS TRUE)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f15_exact_head')} ON ${t}(tenant_id,repository_ref,head_sha,run_id,attempt)`,
		);
		const guard = escape.functionName('nrj8n_f15_evidence_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' OR OLD.archived THEN RAISE EXCEPTION 'CI evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.repository_ref,NEW.head_sha,NEW.run_id,NEW.attempt,NEW.policy_json,NEW.eval_json,NEW.evidence_json,NEW.evidence_signature,NEW.evidence_digest) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.repository_ref,OLD.head_sha,OLD.run_id,OLD.attempt,OLD.policy_json,OLD.eval_json,OLD.evidence_json,OLD.evidence_signature,OLD.evidence_digest)
				OR NOT NEW.archived OR NEW.version<>OLD.version+1 THEN RAISE EXCEPTION 'Invalid CI evidence transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f15_ci_immutable')} BEFORE UPDATE OR DELETE ON ${t} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const t = escape.tableName('nrj8n_ci_evidence_f15'),
			rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${t}) AS has_data`,
			);
		if (!Object.is(rows[0]?.has_data, false))
			throw Error('CI rollback blocked: preserve hosted evidence.');
		await runQuery(`DROP TABLE ${t}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f15_evidence_guard')}()`);
	}
}
