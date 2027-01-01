import type { MigrationContext, ReversibleMigration } from '../migration-types';

/** F51 registered encrypted handoff state with immutable checkpoint identity. */
export class CreateNrj8nAgentCheckpointHandoffs1796655486751 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_agent_checkpoint_handoffs_f51');
		await runQuery(`CREATE TABLE ${table} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
			payload JSONB NOT NULL,
			created_by TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id, idempotency_key),
			CHECK (jsonb_typeof(payload) = 'object' AND
				payload ?& ARRAY['status','agentSessionId','microVmId','createdBy',
					'checkpointDigestSha256','requestDigestSha256','encryptedCheckpoint',
					'callbackNonce','callbackExpiresAtMs','requiredApprovals','approvalActorIds',
					'idleVmMinutesBurned','resumedAt'] AND
				jsonb_typeof(payload->'status') = 'string' AND
				jsonb_typeof(payload->'createdBy') = 'string' AND
				jsonb_typeof(payload->'checkpointDigestSha256') = 'string' AND
				jsonb_typeof(payload->'requestDigestSha256') = 'string' AND
				jsonb_typeof(payload->'callbackNonce') = 'string' AND
				NOT (payload ? 'callbackTokenSignature') AND
				payload->>'createdBy' = created_by AND
				payload->>'status' IN ('suspended','resume_requested','resumed','cancelled') AND
				payload->>'checkpointDigestSha256' ~ '^[a-f0-9]{64}$' AND
				payload->>'requestDigestSha256' ~ '^[a-f0-9]{64}$' AND
				payload->>'callbackNonce' ~ '^[a-f0-9]{64}$' AND
				jsonb_typeof(payload->'encryptedCheckpoint') = 'object' AND
				jsonb_typeof(payload->'callbackExpiresAtMs') = 'number' AND
				jsonb_typeof(payload->'requiredApprovals') = 'number' AND
				(payload->>'requiredApprovals')::integer BETWEEN 1 AND 10 AND
				jsonb_typeof(payload->'approvalActorIds') = 'array'),
			CHECK (payload->>'status' = 'resumed' OR
				(payload->'idleVmMinutesBurned' = 'null'::jsonb AND payload->'resumedAt' = 'null'::jsonb)),
			CHECK (payload->>'status' NOT IN ('resume_requested','resumed') OR
				jsonb_array_length(payload->'approvalActorIds') >= (payload->>'requiredApprovals')::integer)
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f51_tenant_updated')}
			ON ${table} (tenant_id, updated_at DESC)`);

		const guard = escape.functionName('nrj8n_f51_handoff_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP = 'DELETE' THEN
					IF OLD.payload->>'status' NOT IN ('resumed','cancelled') THEN
						RAISE EXCEPTION 'Pending agent handoff cannot be deleted';
					END IF;
					RETURN OLD;
				END IF;
				IF OLD.payload->>'status' IN ('resumed','cancelled') THEN
					RAISE EXCEPTION 'Terminal agent handoff is immutable';
				END IF;
				IF OLD.payload->>'status' = 'resume_requested' AND NEW.payload->>'status' <> 'resumed' THEN
					RAISE EXCEPTION 'Resume intent cannot move backwards';
				END IF;
				IF NEW.id IS DISTINCT FROM OLD.id OR
					NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					NEW.created_by IS DISTINCT FROM OLD.created_by OR
					NEW.version <> OLD.version + 1 OR
					(NEW.payload - ARRAY['status','approvalActorIds','reviewerNote','decisionAt',
						'resumedAt','idleVmMinutesBurned','cloudEvent','degradedFallbackUsed'])
					IS DISTINCT FROM
					(OLD.payload - ARRAY['status','approvalActorIds','reviewerNote','decisionAt',
						'resumedAt','idleVmMinutesBurned','cloudEvent','degradedFallbackUsed']) THEN
					RAISE EXCEPTION 'Agent checkpoint identity is immutable';
				END IF;
				IF NOT ((NEW.payload->'approvalActorIds') @> (OLD.payload->'approvalActorIds')) OR
					jsonb_array_length(NEW.payload->'approvalActorIds') <>
					(SELECT COUNT(DISTINCT actor) FROM jsonb_array_elements_text(
						NEW.payload->'approvalActorIds') AS actors(actor)) THEN
					RAISE EXCEPTION 'Agent handoff approvals must be distinct and append-only';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f51_handoff_immutable')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_agent_checkpoint_handoffs_f51');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		const hasData: unknown = rows[0]?.has_data;
		if (typeof hasData !== 'boolean' || hasData) {
			throw new Error('Agent handoff rollback blocked: preserve encrypted checkpoints first.');
		}
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f51_handoff_guard')}()`);
	}
}
