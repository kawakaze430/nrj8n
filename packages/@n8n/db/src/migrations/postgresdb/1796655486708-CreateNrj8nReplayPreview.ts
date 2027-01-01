import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nReplayPreview1796655486708 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const jobs = escape.tableName('nrj8n_core_f08_state_f08'),
			attempts = escape.tableName('nrj8n_replay_attempts_f08');
		await runQuery(`CREATE TABLE ${jobs}(
			id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,idempotency_key TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('quarantined','preview_queued','previewed')),
			payload_json JSONB NOT NULL,audit_checksum CHAR(64) NOT NULL CHECK(audit_checksum~'^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK(version>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(tenant_id,idempotency_key),UNIQUE(tenant_id,id),
			CHECK(jsonb_typeof(payload_json)='object' AND payload_json ?& ARRAY['workflowId','executionId','originalPayloadRef',
				'originalPayloadDigest','createdBy','requestDigest','maxReplayAttempts','replayAttempts','deadLetterState'] AND
				NOT(payload_json ?| ARRAY['originalPayload','patchPayload','operations']) AND
				payload_json->>'originalPayloadDigest'~'^[a-f0-9]{64}$' AND payload_json->>'requestDigest'~'^[a-f0-9]{64}$' AND
				payload_json->>'deadLetterState'=status AND (payload_json->>'maxReplayAttempts')::integer BETWEEN 1 AND 10 AND
				(payload_json->>'replayAttempts')::integer BETWEEN 0 AND (payload_json->>'maxReplayAttempts')::integer AND
				(status<>'preview_queued' OR (payload_json ?& ARRAY['encryptedPlan','planDigest','planVersion'] AND
					(payload_json->>'planVersion')::integer=version)) AND
				(status<>'previewed' OR payload_json ? 'previewResult'))
		)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f08_recent')} ON ${jobs}(tenant_id,updated_at DESC)`,
		);
		await runQuery(`CREATE TABLE ${attempts}(
			tenant_id TEXT NOT NULL,job_id TEXT NOT NULL,attempt INTEGER NOT NULL CHECK(attempt BETWEEN 1 AND 10),
			plan_digest CHAR(64) NOT NULL CHECK(plan_digest~'^[a-f0-9]{64}$'),status TEXT NOT NULL CHECK(status IN('verified','failed')),
			output_digest CHAR(64) CHECK(output_digest~'^[a-f0-9]{64}$'),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY(tenant_id,job_id,attempt),FOREIGN KEY(tenant_id,job_id) REFERENCES ${jobs}(tenant_id,id) ON DELETE RESTRICT,
			CHECK((status='verified')=(output_digest IS NOT NULL))
		)`);
		const jobGuard = escape.functionName('nrj8n_f08_job_guard');
		await runQuery(`CREATE FUNCTION ${jobGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Replay job history is immutable'; END IF;
				IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					NEW.version<>OLD.version+1 OR
					(NEW.payload_json-ARRAY['planVersion','planDigest','encryptedPlan','deadLetterState','degradedFallbackUsed','previewResult','replayAttempts','cloudEvent']) IS DISTINCT FROM
					(OLD.payload_json-ARRAY['planVersion','planDigest','encryptedPlan','deadLetterState','degradedFallbackUsed','previewResult','replayAttempts','cloudEvent']) OR
					(OLD.status='preview_queued' AND (NEW.status NOT IN('quarantined','previewed') OR
						(NEW.payload_json->>'replayAttempts')::integer<>(OLD.payload_json->>'replayAttempts')::integer+1 OR
						NEW.payload_json->>'planDigest' IS DISTINCT FROM OLD.payload_json->>'planDigest')) OR
					(OLD.status<>'preview_queued' AND (NEW.status<>'preview_queued' OR
						NEW.payload_json->>'replayAttempts' IS DISTINCT FROM OLD.payload_json->>'replayAttempts')) THEN
					RAISE EXCEPTION 'Invalid replay preview state transition';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f08_job_immutable')} BEFORE UPDATE OR DELETE ON ${jobs}
			FOR EACH ROW EXECUTE FUNCTION ${jobGuard}()`);
		const attemptGuard = escape.functionName('nrj8n_f08_attempt_guard');
		await runQuery(`CREATE FUNCTION ${attemptGuard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'Replay attempt evidence is immutable'; END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f08_attempt_immutable')} BEFORE UPDATE OR DELETE ON ${attempts}
			FOR EACH ROW EXECUTE FUNCTION ${attemptGuard}()`);
	}
	async down({ escape, runQuery }: MigrationContext) {
		const jobs = escape.tableName('nrj8n_core_f08_state_f08'),
			attempts = escape.tableName('nrj8n_replay_attempts_f08');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${jobs}) OR EXISTS(SELECT 1 FROM ${attempts}) AS has_data`,
		);
		const data: unknown = rows[0]?.has_data;
		if (typeof data !== 'boolean' || data)
			throw new Error('Replay rollback blocked: preserve preview history.');
		await runQuery(`DROP TABLE ${attempts}`);
		await runQuery(`DROP TABLE ${jobs}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f08_attempt_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f08_job_guard')}()`);
	}
}
