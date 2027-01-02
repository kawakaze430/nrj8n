import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nErpJournalEvidence1796655486774 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const journals = escape.tableName('nrj8n_erp_ledger_sync_f74');
		await runQuery(`CREATE TABLE ${journals} (
			id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),
			tenant_id TEXT NOT NULL,origin_key CHAR(64) NOT NULL CHECK(origin_key~'^[a-f0-9]{64}$'),
			target_system TEXT NOT NULL CHECK(target_system IN('netsuite','xero','quickbooks','stripe','r20_invoice_ninja')),
			target_connection TEXT NOT NULL,target_ledger TEXT NOT NULL,
			payload_json JSONB NOT NULL,intent_digest CHAR(64) NOT NULL CHECK(intent_digest~'^[a-f0-9]{64}$'),
			status TEXT NOT NULL CHECK(status IN('pending','posted','discrepancy','archived')),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),receipt_json JSONB,target_journal_id TEXT,discrepancy_code TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,origin_key,target_system,target_connection,target_ledger),
			UNIQUE(tenant_id,target_system,target_connection,target_ledger,target_journal_id),
			CHECK((payload_json ?& ARRAY['request','origin','originKey','sourceJournal','targetJournal','sourceEvidenceDigest','mappingDigest'] AND
				payload_json->>'originKey'=origin_key AND payload_json->'request'->'target'->>'system'=target_system AND
				payload_json->'request'->'target'->>'connectionRef'=target_connection AND payload_json->'request'->'target'->>'ledgerRef'=target_ledger AND
				(payload_json->'sourceJournal'->>'totalMinor')::numeric=(payload_json->'targetJournal'->>'totalMinor')::numeric AND
				(payload_json->'targetJournal'->>'totalMinor')::numeric BETWEEN 1 AND 9000000000000000000 AND
				payload_json->'sourceJournal'->>'currency'=payload_json->'targetJournal'->>'currency' AND
				payload_json->'sourceJournal'->>'minorScale'=payload_json->'targetJournal'->>'minorScale') IS TRUE),
			CHECK(((status='pending' AND receipt_json IS NULL AND target_journal_id IS NULL AND discrepancy_code IS NULL) OR
				(status IN('posted','archived') AND jsonb_typeof(receipt_json)='object' AND target_journal_id IS NOT NULL AND discrepancy_code IS NULL AND
					receipt_json->>'journalId'=target_journal_id AND receipt_json->>'digest'=payload_json->'targetJournal'->>'digest' AND
					receipt_json->>'totalMinor'=payload_json->'targetJournal'->>'totalMinor') OR
				(status IN('discrepancy','archived') AND receipt_json IS NULL AND target_journal_id IS NULL AND
					discrepancy_code IN('ERP_SOURCE_OR_MAPPING_CHANGED','ERP_TARGET_JOURNAL_MISMATCH'))) IS TRUE)
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f74_tenant_recent')} ON ${journals}(tenant_id,created_at DESC)`,
		);
		const guard = escape.functionName('nrj8n_f74_journal_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'ERP journal history is immutable'; END IF;
			IF NEW.version<>OLD.version+1 OR
				(to_jsonb(NEW)-ARRAY['status','version','receipt_json','target_journal_id','discrepancy_code','updated_at']) IS DISTINCT FROM
				(to_jsonb(OLD)-ARRAY['status','version','receipt_json','target_journal_id','discrepancy_code','updated_at']) OR
				(OLD.status='pending' AND NEW.status NOT IN('posted','discrepancy')) OR
				(OLD.status IN('posted','discrepancy') AND (NEW.status<>'archived' OR
					ROW(NEW.receipt_json,NEW.target_journal_id,NEW.discrepancy_code) IS DISTINCT FROM ROW(OLD.receipt_json,OLD.target_journal_id,OLD.discrepancy_code))) OR
				OLD.status='archived' THEN RAISE EXCEPTION 'Invalid ERP journal evidence transition'; END IF;
			RETURN NEW;
		END; $$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f74_journal_immutable')} BEFORE UPDATE OR DELETE ON ${journals}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const journals = escape.tableName('nrj8n_erp_ledger_sync_f74');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${journals}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('ERP rollback blocked: preserve financial evidence.');
		await runQuery(`DROP TABLE ${journals}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f74_journal_guard')}()`);
	}
}
