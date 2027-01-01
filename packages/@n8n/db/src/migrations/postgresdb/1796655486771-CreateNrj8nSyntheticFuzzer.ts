import type { MigrationContext, ReversibleMigration } from '../migration-types';
export class CreateNrj8nSyntheticFuzzer1796655486771 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const f = escape.tableName('nrj8n_webhook_fuzzer_f71'),
			c = escape.tableName('nrj8n_fuzz_cases_f71');
		await runQuery(`CREATE TABLE ${f}(id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,webhook_id TEXT NOT NULL,capture_id TEXT NOT NULL,revision TEXT NOT NULL,
			source_commitment CHAR(64) NOT NULL CHECK(source_commitment~'^[a-f0-9]{64}$'),masking_receipt_id TEXT NOT NULL,fixture_digest CHAR(64) NOT NULL CHECK(fixture_digest~'^[a-f0-9]{64}$'),
			sealed_json JSONB NOT NULL CHECK(jsonb_typeof(sealed_json)='object' AND sealed_json ?& ARRAY['keyId','ivHex','tagHex','ciphertextHex']),
			synthetic_scalar_count INTEGER NOT NULL CHECK(synthetic_scalar_count>=0),case_count INTEGER NOT NULL CHECK(case_count BETWEEN 1 AND 200),
			status TEXT NOT NULL CHECK(status IN('ready','passed','failed')),version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),
			crash_count INTEGER CHECK(crash_count>=0),timeout_count INTEGER CHECK(timeout_count>=0),handled_error_count INTEGER CHECK(handled_error_count>=0),passed_count INTEGER CHECK(passed_count>=0),
			sum_duration_ms INTEGER CHECK(sum_duration_ms>=0),max_duration_ms INTEGER CHECK(max_duration_ms>=0),result_digest CHAR(64) CHECK(result_digest~'^[a-f0-9]{64}$'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),UNIQUE(tenant_id,id),
			CHECK((status='ready' AND result_digest IS NULL AND crash_count IS NULL AND timeout_count IS NULL AND handled_error_count IS NULL AND passed_count IS NULL AND sum_duration_ms IS NULL AND max_duration_ms IS NULL)
				OR(status IN('passed','failed') AND result_digest IS NOT NULL AND (crash_count+timeout_count+handled_error_count+passed_count=case_count AND sum_duration_ms>=max_duration_ms AND (status='failed')=(crash_count+timeout_count>0)) IS TRUE))
		)`);
		await runQuery(`CREATE TABLE ${c}(tenant_id TEXT NOT NULL,fixture_id CHAR(64) NOT NULL,case_id CHAR(64) NOT NULL CHECK(case_id~'^[a-f0-9]{64}$'),
			case_digest CHAR(64) NOT NULL CHECK(case_digest~'^[a-f0-9]{64}$'),category TEXT NOT NULL CHECK(category IN('nulls','unicode_overflow','array_10x','malformed_dates')),
			receipt_json JSONB NOT NULL CHECK(jsonb_typeof(receipt_json)='object'),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,fixture_id,case_id),UNIQUE(tenant_id,fixture_id,case_digest),FOREIGN KEY(tenant_id,fixture_id) REFERENCES ${f}(tenant_id,id),
			CHECK((receipt_json->>'tenantId'=tenant_id AND receipt_json->>'fixtureId'=fixture_id AND receipt_json->>'caseId'=case_id AND receipt_json->>'caseDigest'=case_digest
				AND receipt_json->'networkDisabled'='true'::jsonb AND receipt_json->'liveCredentialsDisabled'='true'::jsonb AND receipt_json->'syntheticOnly'='true'::jsonb) IS TRUE)
		)`);
		const fg = escape.functionName('nrj8n_f71_fixture_guard'),
			cg = escape.functionName('nrj8n_f71_case_guard');
		await runQuery(`CREATE FUNCTION ${fg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Fuzz fixture evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workflow_id,NEW.webhook_id,NEW.capture_id,NEW.revision,NEW.source_commitment,NEW.masking_receipt_id,NEW.fixture_digest,NEW.sealed_json,NEW.synthetic_scalar_count,NEW.case_count,NEW.created_at) IS DISTINCT FROM
				ROW(OLD.id,OLD.tenant_id,OLD.workflow_id,OLD.webhook_id,OLD.capture_id,OLD.revision,OLD.source_commitment,OLD.masking_receipt_id,OLD.fixture_digest,OLD.sealed_json,OLD.synthetic_scalar_count,OLD.case_count,OLD.created_at)
				OR OLD.status<>'ready' OR NEW.status NOT IN('passed','failed') OR NEW.version<>OLD.version+1 THEN RAISE EXCEPTION 'Invalid immutable fixture transition'; END IF;
			RETURN NEW; END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f71_fixture_immutable')} BEFORE UPDATE OR DELETE ON ${f} FOR EACH ROW EXECUTE FUNCTION ${fg}()`,
		);
		await runQuery(
			`CREATE FUNCTION ${cg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Signed fuzz case evidence is immutable'; END; $$`,
		);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f71_case_immutable')} BEFORE UPDATE OR DELETE ON ${c} FOR EACH ROW EXECUTE FUNCTION ${cg}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const f = escape.tableName('nrj8n_webhook_fuzzer_f71'),
			c = escape.tableName('nrj8n_fuzz_cases_f71');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${f}) OR EXISTS(SELECT 1 FROM ${c}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error(
				'Fuzz fixture rollback blocked: preserve encrypted fixture and case evidence.',
			);
		await runQuery(`DROP TABLE ${c}`);
		await runQuery(`DROP TABLE ${f}`);
		for (const fn of ['nrj8n_f71_case_guard', 'nrj8n_f71_fixture_guard'])
			await runQuery(`DROP FUNCTION ${escape.functionName(fn)}()`);
	}
}
