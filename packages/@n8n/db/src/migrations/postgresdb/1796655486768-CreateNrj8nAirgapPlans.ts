import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nAirgapPlans1796655486768 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const plans = escape.tableName('nrj8n_airgap_k8s_operator_f68'),
			receipts = escape.tableName('nrj8n_airgap_receipts_f68');
		await runQuery(`CREATE TABLE ${plans}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('planned','observed_ready','archived')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			cluster_name TEXT GENERATED ALWAYS AS (payload_json->'config'->>'clusterName') STORED NOT NULL,
			namespace TEXT GENERATED ALWAYS AS (payload_json->'config'->>'namespace') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),UNIQUE(tenant_id,cluster_name,namespace),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['config','profile','operationId','manifestDigest','manifestJson','observation'] AND
				payload_json->>'manifestDigest'~'^[a-f0-9]{64}$' AND jsonb_typeof(payload_json->'manifestJson')='array'),
			CHECK(status<>'planned' OR payload_json->'observation'='null'::jsonb),
			CHECK(status<>'observed_ready' OR jsonb_typeof(payload_json->'observation')='object')
		)`);
		await runQuery(`CREATE TABLE ${receipts}(
			tenant_id TEXT NOT NULL,plan_id TEXT NOT NULL,operation_id TEXT NOT NULL,receipt_id TEXT NOT NULL,
			manifest_digest CHAR(64) NOT NULL CHECK(manifest_digest~'^[a-f0-9]{64}$'),receipt_json JSONB NOT NULL,
			receipt_digest CHAR(64) NOT NULL CHECK(receipt_digest~'^[a-f0-9]{64}$'),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,plan_id,receipt_id),FOREIGN KEY(tenant_id,plan_id) REFERENCES ${plans}(tenant_id,id) ON DELETE RESTRICT
		)`);
		const receiptGuard = escape.functionName('nrj8n_f68_receipt_immutable');
		await runQuery(`CREATE FUNCTION ${receiptGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'Airgap observation history is immutable'; END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f68_receipt_guard')} BEFORE UPDATE OR DELETE ON ${receipts}
			FOR EACH ROW EXECUTE FUNCTION ${receiptGuard}()`);
		const planGuard = escape.functionName('nrj8n_f68_plan_guard');
		await runQuery(`CREATE FUNCTION ${planGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Airgap plan history cannot be deleted'; END IF;
				IF OLD.status='archived' OR NEW.version<>OLD.version+1 OR NEW.id<>OLD.id OR NEW.tenant_id<>OLD.tenant_id OR NEW.idempotency_key<>OLD.idempotency_key
					OR NEW.payload_json->'config'->>'clusterName' IS DISTINCT FROM OLD.payload_json->'config'->>'clusterName'
					OR NEW.payload_json->'config'->>'namespace' IS DISTINCT FROM OLD.payload_json->'config'->>'namespace'
				THEN RAISE EXCEPTION 'Invalid airgap plan transition'; END IF;
				IF NEW.status='observed_ready' AND NOT EXISTS(SELECT 1 FROM ${receipts} r WHERE r.tenant_id=NEW.tenant_id AND r.plan_id=NEW.id
					AND r.operation_id=NEW.payload_json->>'operationId' AND r.manifest_digest=NEW.payload_json->>'manifestDigest'
					AND r.receipt_digest=NEW.payload_json->'observation'->>'receiptDigest' AND r.receipt_json=NEW.payload_json->'observation')
				THEN RAISE EXCEPTION 'Ready requires matching stored observation'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f68_plan_transition')} BEFORE UPDATE OR DELETE ON ${plans}
			FOR EACH ROW EXECUTE FUNCTION ${planGuard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const plans = escape.tableName('nrj8n_airgap_k8s_operator_f68'),
			receipts = escape.tableName('nrj8n_airgap_receipts_f68');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${plans}) OR EXISTS(SELECT 1 FROM ${receipts}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Airgap rollback blocked: retain observed cluster evidence.');
		await runQuery(`DROP TABLE ${receipts}`);
		await runQuery(`DROP TABLE ${plans}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f68_receipt_immutable')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f68_plan_guard')}()`);
	}
}
