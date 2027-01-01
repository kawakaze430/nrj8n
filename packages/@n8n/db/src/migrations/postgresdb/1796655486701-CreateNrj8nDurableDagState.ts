import type { MigrationContext, ReversibleMigration } from '../migration-types';

/** Durable F01 execution state, registered in the host PostgreSQL migration registry. */
export class CreateNrj8nDurableDagState1796655486701 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f01_state_f01');
		await runQuery(`CREATE TABLE ${table} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN
				('queued', 'running', 'checkpointed', 'completed', 'failed', 'cancelled')),
			payload_json JSONB NOT NULL,
			audit_checksum CHAR(64) NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id, idempotency_key),
			CHECK (jsonb_typeof(payload_json) = 'object' AND
				payload_json ?& ARRAY['workflowName', 'topologicalOrder', 'dependencies',
					'encryptedDefinition', 'encryptedCheckpoint', 'requestDigest', 'completedNodes'] AND
				jsonb_typeof(payload_json->'topologicalOrder') = 'array' AND
				jsonb_typeof(payload_json->'completedNodes') = 'array' AND
				jsonb_typeof(payload_json->'dependencies') = 'object' AND
				jsonb_typeof(payload_json->'encryptedDefinition') = 'object' AND
				jsonb_typeof(payload_json->'encryptedCheckpoint') = 'object' AND
				jsonb_typeof(payload_json->'requestDigest') = 'string' AND
				payload_json->>'requestDigest' ~ '^[0-9a-f]{64}$'),
			CHECK (status <> 'completed' OR
				jsonb_array_length(payload_json->'completedNodes') =
				jsonb_array_length(payload_json->'topologicalOrder'))
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f01_tenant_updated')}
			ON ${table} (tenant_id, updated_at DESC)`);

		const guard = escape.functionName('nrj8n_f01_state_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP = 'DELETE' THEN
					IF OLD.status NOT IN ('completed', 'failed', 'cancelled') THEN
						RAISE EXCEPTION 'Active DAG execution cannot be deleted';
					END IF;
					RETURN OLD;
				END IF;
				IF OLD.status IN ('completed', 'failed', 'cancelled') THEN
					RAISE EXCEPTION 'Terminal DAG execution is immutable';
				END IF;
				IF NEW.id IS DISTINCT FROM OLD.id OR
					NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					NEW.version <> OLD.version + 1 OR
					(NEW.payload_json - ARRAY['completedNodes', 'encryptedCheckpoint', 'degradedFallbackUsed'])
						IS DISTINCT FROM
					(OLD.payload_json - ARRAY['completedNodes', 'encryptedCheckpoint', 'degradedFallbackUsed']) THEN
					RAISE EXCEPTION 'DAG execution identity or definition is immutable';
				END IF;
				IF NOT ((NEW.payload_json->'completedNodes') @> (OLD.payload_json->'completedNodes')) THEN
					RAISE EXCEPTION 'DAG completion cannot move backwards';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f01_execution_guard')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f01_state_f01');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		const hasData: unknown = rows[0]?.has_data;
		if (typeof hasData !== 'boolean' || hasData) {
			throw new Error('Durable DAG rollback blocked: preserve execution state first.');
		}
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f01_state_guard')}()`);
	}
}
