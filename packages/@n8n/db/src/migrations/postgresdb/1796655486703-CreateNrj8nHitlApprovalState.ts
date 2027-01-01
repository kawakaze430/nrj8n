import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nHitlApprovalState1796655486703 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f03_state_f03');
		await runQuery(`CREATE TABLE ${table} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('pending','escalated','approved','rejected')),
			payload_json JSONB NOT NULL,
			audit_checksum CHAR(64) NOT NULL CHECK (audit_checksum ~ '^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
			CHECK (version > 1 OR status = 'pending'),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id,idempotency_key),
			CHECK (jsonb_typeof(payload_json) = 'object' AND
				payload_json ?& ARRAY['workflowId','nodeId','createdBy','requestDigest',
					'approvers','decisions','requiredQuorum','lamportClock','expiresAt','quorumMet','rejected'] AND
				jsonb_typeof(payload_json->'quorumMet') = 'boolean' AND
				jsonb_typeof(payload_json->'rejected') = 'boolean' AND
				payload_json->>'requestDigest' ~ '^[a-f0-9]{64}$' AND
				jsonb_typeof(payload_json->'approvers') = 'array' AND
				jsonb_typeof(payload_json->'decisions') = 'array' AND
				jsonb_array_length(payload_json->'approvers') BETWEEN 1 AND 100 AND
				(payload_json->>'requiredQuorum')::integer BETWEEN 1 AND 20 AND
				(payload_json->>'requiredQuorum')::integer <= jsonb_array_length(payload_json->'approvers') AND
				jsonb_array_length(payload_json->'decisions') = version - 1)
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f03_tenant_updated')}
			ON ${table} (tenant_id, updated_at DESC)`);
		const guard = escape.functionName('nrj8n_f03_approval_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			DECLARE vote JSONB; expected_status TEXT; approved_count INTEGER; rejected_count INTEGER; escalated_count INTEGER;
			BEGIN
				IF TG_OP = 'DELETE' THEN
					RAISE EXCEPTION 'Approval history is immutable';
				END IF;
				IF OLD.status IN ('approved','rejected') OR (OLD.payload_json->>'expiresAt')::timestamptz <= clock_timestamp() OR NEW.id IS DISTINCT FROM OLD.id OR
					NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					NEW.version <> OLD.version + 1 OR
					(NEW.payload_json - ARRAY['decisions','lamportClock','quorumMet','rejected']) IS DISTINCT FROM
					(OLD.payload_json - ARRAY['decisions','lamportClock','quorumMet','rejected']) OR
					(NEW.payload_json->'decisions') - (NEW.version - 2) IS DISTINCT FROM OLD.payload_json->'decisions' OR
					(NEW.payload_json->>'lamportClock')::bigint <= (OLD.payload_json->>'lamportClock')::bigint THEN
					RAISE EXCEPTION 'Approval transition or immutable identity invalid';
				END IF;
				vote := NEW.payload_json->'decisions'->(NEW.version - 2);
				IF vote->>'actorId' IS NULL OR NOT (OLD.payload_json->'approvers' ? (vote->>'actorId')) OR
					EXISTS (SELECT 1 FROM jsonb_array_elements(OLD.payload_json->'decisions') AS d
						WHERE d->>'actorId' = vote->>'actorId') OR
					vote->>'decision' IS NULL OR vote->>'decision' NOT IN ('approve','reject','escalate') OR
					(vote->>'lamportClock')::bigint IS DISTINCT FROM (NEW.payload_json->>'lamportClock')::bigint THEN
					RAISE EXCEPTION 'Invalid approval delta';
				END IF;
				SELECT count(*) FILTER (WHERE d->>'decision' = 'approve'),
					count(*) FILTER (WHERE d->>'decision' = 'reject'),
					count(*) FILTER (WHERE d->>'decision' = 'escalate')
				INTO approved_count, rejected_count, escalated_count
				FROM jsonb_array_elements(NEW.payload_json->'decisions') AS d;
				expected_status := CASE WHEN rejected_count > 0 THEN 'rejected'
					WHEN approved_count >= (NEW.payload_json->>'requiredQuorum')::integer THEN 'approved'
					WHEN escalated_count > 0 THEN 'escalated' ELSE 'pending' END;
				IF NEW.status <> expected_status OR
					(NEW.payload_json->>'quorumMet')::boolean IS DISTINCT FROM (expected_status = 'approved') OR
					(NEW.payload_json->>'rejected')::boolean IS DISTINCT FROM (expected_status = 'rejected') THEN
					RAISE EXCEPTION 'Approval status does not match votes';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f03_approval_immutable')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f03_state_f03');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		const hasData: unknown = rows[0]?.has_data;
		if (typeof hasData !== 'boolean' || hasData) {
			throw new Error('HITL rollback blocked: preserve immutable approval history first.');
		}
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f03_approval_guard')}()`);
	}
}
