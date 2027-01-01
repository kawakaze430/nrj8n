import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nSchemaDriftEvidence1796655486765 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_schema_drift_mapper_f65');
		await runQuery(`CREATE TABLE ${table}(
			id CHAR(64) PRIMARY KEY CHECK(id~'^[a-f0-9]{64}$'),tenant_id TEXT NOT NULL,workflow_id TEXT NOT NULL,
			trigger_source TEXT NOT NULL,observation_id TEXT NOT NULL,revision TEXT NOT NULL,observer_id TEXT NOT NULL,payload_ref TEXT NOT NULL,
			contract_digest CHAR(64) NOT NULL CHECK(contract_digest~'^[a-f0-9]{64}$'),payload_digest CHAR(64) NOT NULL CHECK(payload_digest~'^[a-f0-9]{64}$'),
			violations_json JSONB NOT NULL CHECK(jsonb_typeof(violations_json)='array'),mappings_json JSONB NOT NULL CHECK(jsonb_typeof(mappings_json)='array'),
			patch_digest CHAR(64) CHECK(patch_digest~'^[a-f0-9]{64}$'),status TEXT NOT NULL CHECK(status IN('healthy','pause_pending','paused_dlq','approved','healed')),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),approval_id TEXT,reviewer_id TEXT,pause_receipt TEXT,apply_receipt TEXT,new_revision TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),UNIQUE(tenant_id,workflow_id,trigger_source,observation_id),
			CHECK((status='healthy')=(jsonb_array_length(violations_json)=0)),
			CHECK((patch_digest IS NULL)=(jsonb_array_length(mappings_json)=0)),
			CHECK((status IN('paused_dlq','approved','healed'))=(pause_receipt IS NOT NULL)),
			CHECK((status IN('approved','healed'))=(approval_id IS NOT NULL AND reviewer_id IS NOT NULL AND patch_digest IS NOT NULL)),
			CHECK(reviewer_id IS NULL OR reviewer_id<>observer_id),
			CHECK((status='healed')=(apply_receipt IS NOT NULL AND new_revision IS NOT NULL)),
			CHECK(new_revision IS NULL OR new_revision<>revision)
		)`);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f65_unique_approval')} ON ${table}(tenant_id,approval_id) WHERE approval_id IS NOT NULL`,
		);
		const guard = escape.functionName('nrj8n_f65_evidence_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Schema drift observation evidence is immutable'; END IF;
			IF ROW(NEW.id,NEW.tenant_id,NEW.workflow_id,NEW.trigger_source,NEW.observation_id,NEW.revision,NEW.observer_id,NEW.payload_ref,
				NEW.contract_digest,NEW.payload_digest,NEW.violations_json,NEW.mappings_json,NEW.patch_digest,NEW.created_at)
				IS DISTINCT FROM ROW(OLD.id,OLD.tenant_id,OLD.workflow_id,OLD.trigger_source,OLD.observation_id,OLD.revision,OLD.observer_id,OLD.payload_ref,
				OLD.contract_digest,OLD.payload_digest,OLD.violations_json,OLD.mappings_json,OLD.patch_digest,OLD.created_at)
				OR NEW.version<>OLD.version+1 THEN RAISE EXCEPTION 'Immutable schema drift observation'; END IF;
			IF OLD.status='pause_pending' AND NEW.status='paused_dlq' THEN RETURN NEW; END IF;
			IF OLD.status='paused_dlq' AND NEW.status='approved' AND NEW.pause_receipt=OLD.pause_receipt THEN RETURN NEW; END IF;
			IF OLD.status='approved' AND NEW.status='healed' AND ROW(NEW.pause_receipt,NEW.approval_id,NEW.reviewer_id)
				IS NOT DISTINCT FROM ROW(OLD.pause_receipt,OLD.approval_id,OLD.reviewer_id) THEN RETURN NEW; END IF;
			RAISE EXCEPTION 'Invalid drift evidence transition';
		END; $$`);
		await runQuery(
			`CREATE TRIGGER ${escape.triggerName('nrj8n_f65_evidence_immutable')} BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`,
		);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_schema_drift_mapper_f65');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Schema drift rollback blocked: preserve observation and approval evidence.');
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f65_evidence_guard')}()`);
	}
}
