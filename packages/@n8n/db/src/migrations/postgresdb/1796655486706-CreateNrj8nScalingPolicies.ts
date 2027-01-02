import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nScalingPolicies1796655486706 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const policies = escape.tableName('nrj8n_core_f06_state_f06');
		const intents = escape.tableName('nrj8n_scale_intents_f06');
		await runQuery(`CREATE TABLE ${policies}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('active','paused','degraded')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			queue_name TEXT GENERATED ALWAYS AS (payload_json->>'queueName') STORED NOT NULL,
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,queue_name),UNIQUE(tenant_id,id,queue_name),
			CHECK(queue_name~'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$'),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['queueName','minWorkers','maxWorkers','targetJobsPerWorker',
				'memoryCeilingMb','scaleUpStep','scaleDownStep','cooldownMs','telemetryMaxAgeMs','lastScaleAtMs','lastDecision'])
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f06_policy_recent')} ON ${policies}(tenant_id,updated_at DESC)`,
		);
		await runQuery(`CREATE TABLE ${intents}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,policy_id TEXT NOT NULL,queue_name TEXT NOT NULL,
			expected_workers INTEGER NOT NULL CHECK(expected_workers BETWEEN 0 AND 1000),desired_workers INTEGER NOT NULL CHECK(desired_workers BETWEEN 1 AND 1000),
			provider_fence JSONB CHECK(provider_fence IS NULL OR (jsonb_typeof(provider_fence)='object' AND provider_fence ?& ARRAY['deploymentUid','generation','priorOperation'])),
			status TEXT NOT NULL CHECK(status IN('queued','applied','superseded')),lease_id TEXT,lease_until TIMESTAMPTZ,
			dispatched_at TIMESTAMPTZ,receipt_digest CHAR(64) CHECK(receipt_digest~'^[a-f0-9]{64}$'),provider_receipt JSONB,applied_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			FOREIGN KEY(tenant_id,policy_id,queue_name) REFERENCES ${policies}(tenant_id,id,queue_name) ON DELETE RESTRICT,
			CHECK(desired_workers<>expected_workers),CHECK((lease_id IS NULL)=(lease_until IS NULL)),
			CHECK((status='applied' AND dispatched_at IS NOT NULL AND receipt_digest IS NOT NULL AND provider_receipt IS NOT NULL AND applied_at IS NOT NULL AND lease_id IS NULL)
				OR(status='queued' AND receipt_digest IS NULL AND provider_receipt IS NULL AND applied_at IS NULL)
				OR(status='superseded' AND dispatched_at IS NULL AND receipt_digest IS NULL AND provider_receipt IS NULL AND applied_at IS NULL AND lease_id IS NULL)),
			CHECK(provider_receipt IS NULL OR ((provider_receipt->>'operationId'=id AND provider_receipt->>'tenantId'=tenant_id AND provider_receipt->>'queueName'=queue_name AND (provider_receipt->>'desiredWorkers')::integer=desired_workers AND provider_receipt->>'applied'='true' AND length(provider_receipt->>'receiptId') BETWEEN 1 AND 255) IS TRUE))
		)`);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f06_pending_policy')} ON ${intents}(tenant_id,policy_id) WHERE status='queued'`,
		);
		const guard = escape.functionName('nrj8n_f06_intent_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Scaling history is immutable'; END IF;
				IF OLD.status<>'queued' OR (to_jsonb(NEW)-ARRAY['status','lease_id','lease_until','dispatched_at','receipt_digest','provider_receipt','applied_at']) IS DISTINCT FROM
					(to_jsonb(OLD)-ARRAY['status','lease_id','lease_until','dispatched_at','receipt_digest','provider_receipt','applied_at']) OR
					(OLD.dispatched_at IS NOT NULL AND NEW.dispatched_at IS DISTINCT FROM OLD.dispatched_at)
				THEN RAISE EXCEPTION 'Invalid scale intent transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f06_intent_immutable')} BEFORE UPDATE OR DELETE ON ${intents}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const policies = escape.tableName('nrj8n_core_f06_state_f06');
		const intents = escape.tableName('nrj8n_scale_intents_f06');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${policies}) OR EXISTS(SELECT 1 FROM ${intents}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Scaling rollback blocked: retain policy and receipt history.');
		await runQuery(`DROP TABLE ${intents}`);
		await runQuery(`DROP TABLE ${policies}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f06_intent_guard')}()`);
	}
}
),provider_receipt JSONB,applied_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			FOREIGN KEY(tenant_id,policy_id,queue_name) REFERENCES ${policies}(tenant_id,id,queue_name) ON DELETE RESTRICT,
			CHECK(desired_workers<>expected_workers),CHECK((lease_id IS NULL)=(lease_until IS NULL)),
			CHECK((status='applied' AND dispatched_at IS NOT NULL AND receipt_digest IS NOT NULL AND applied_at IS NOT NULL AND lease_id IS NULL)
				OR(status='queued' AND receipt_digest IS NULL AND applied_at IS NULL)
				OR(status='superseded' AND dispatched_at IS NULL AND receipt_digest IS NULL AND applied_at IS NULL AND lease_id IS NULL))
		)`);
		await runQuery(
			`CREATE UNIQUE INDEX ${escape.indexName('nrj8n_f06_pending_policy')} ON ${intents}(tenant_id,policy_id) WHERE status='queued'`,
		);
		const guard = escape.functionName('nrj8n_f06_intent_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Scaling history is immutable'; END IF;
				IF OLD.status<>'queued' OR (to_jsonb(NEW)-ARRAY['status','lease_id','lease_until','dispatched_at','receipt_digest','provider_receipt','applied_at']) IS DISTINCT FROM
					(to_jsonb(OLD)-ARRAY['status','lease_id','lease_until','dispatched_at','receipt_digest','provider_receipt','applied_at']) OR
					(OLD.dispatched_at IS NOT NULL AND NEW.dispatched_at IS DISTINCT FROM OLD.dispatched_at)
				THEN RAISE EXCEPTION 'Invalid scale intent transition'; END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f06_intent_immutable')} BEFORE UPDATE OR DELETE ON ${intents}
			FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const policies = escape.tableName('nrj8n_core_f06_state_f06');
		const intents = escape.tableName('nrj8n_scale_intents_f06');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${policies}) OR EXISTS(SELECT 1 FROM ${intents}) AS has_data`,
		);
		if (!Object.is(rows[0]?.has_data, false))
			throw new Error('Scaling rollback blocked: retain policy and receipt history.');
		await runQuery(`DROP TABLE ${intents}`);
		await runQuery(`DROP TABLE ${policies}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f06_intent_guard')}()`);
	}
}
