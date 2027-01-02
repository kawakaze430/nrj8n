import type { MigrationContext, ReversibleMigration } from '../migration-types';

export class CreateNrj8nAgentRunState1796655486704 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f04_state_f04');
		await runQuery(`CREATE TABLE ${table} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('queued','completed','cancelled','failed')),
			payload_json JSONB NOT NULL,
			audit_checksum CHAR(64) NOT NULL CHECK (audit_checksum ~ '^[a-f0-9]{64}$'),
			version INTEGER NOT NULL DEFAULT 1 CHECK (version IN (1,2)),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id,idempotency_key),
			CHECK ((version = 1 AND status = 'queued') OR (version = 2 AND status <> 'queued')),
			CHECK (jsonb_typeof(payload_json) = 'object' AND
				payload_json ?& ARRAY['createdBy','requestDigest','promptDigest','encryptedPrompt',
					'allowedTools','outputSchemaKeys','maxIterations','modelRoute','confidenceScore','sourceSpans','toolTrace','cloudEvent'] AND
				NOT (payload_json ?| ARRAY['prompt','extractedFields','toolArguments','observations']) AND
				payload_json->>'requestDigest' ~ '^[a-f0-9]{64}$' AND
				payload_json->>'promptDigest' ~ '^[a-f0-9]{64}$' AND
				payload_json->'encryptedPrompt'->>'alg' = 'AES-256-GCM' AND
				jsonb_typeof(payload_json->'allowedTools') = 'array' AND
				jsonb_array_length(payload_json->'allowedTools') <= 25 AND
				jsonb_typeof(payload_json->'outputSchemaKeys') = 'array' AND
				jsonb_array_length(payload_json->'outputSchemaKeys') <= 50 AND
				(payload_json->>'maxIterations')::integer BETWEEN 1 AND 25 AND
				jsonb_array_length(payload_json->'toolTrace') <= (payload_json->>'maxIterations')::integer AND
				(payload_json->>'confidenceScore')::numeric BETWEEN 0 AND 1 AND
				payload_json->'cloudEvent'->>'tenantid' = tenant_id AND
				payload_json->'cloudEvent'->'data'->>'status' = status),
			CHECK ((status = 'completed') = (payload_json ? 'encryptedResult')),
			CHECK (status <> 'completed' OR
				(payload_json->'encryptedResult'->>'alg' = 'AES-256-GCM' AND
				 payload_json->>'effectiveModelRoute' IN ('local-heuristic','r38-primary','byok'))),
			CHECK ((status = 'failed') = (payload_json ? 'failureCode'))
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f04_tenant_updated')}
			ON ${table} (tenant_id, updated_at DESC)`);
		await runQuery(
			`CREATE INDEX ${escape.indexName('nrj8n_f04_creator_updated')} ON ${table}(tenant_id,(payload_json->>'createdBy'),updated_at DESC,id)`,
		);
		const guard = escape.functionName('nrj8n_f04_run_guard');
		await runQuery(`CREATE FUNCTION ${guard}() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'Agent run history is immutable'; END IF;
				IF OLD.status <> 'queued' OR NEW.id IS DISTINCT FROM OLD.id OR
					NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
					NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
					NEW.version <> OLD.version + 1 OR
					(NEW.payload_json - ARRAY['effectiveModelRoute','encryptedResult','confidenceScore',
						'providerConfidence','sourceSpans','toolTrace','cloudEvent','degradedFallbackUsed','failureCode']) IS DISTINCT FROM
					(OLD.payload_json - ARRAY['effectiveModelRoute','encryptedResult','confidenceScore',
						'providerConfidence','sourceSpans','toolTrace','cloudEvent','degradedFallbackUsed','failureCode']) THEN
					RAISE EXCEPTION 'Agent request identity or terminal state is immutable';
				END IF;
				IF EXISTS (SELECT 1 FROM jsonb_array_elements(NEW.payload_json->'toolTrace') AS trace
					WHERE trace->>'tool' IS NULL OR NOT (OLD.payload_json->'allowedTools' ? (trace->>'tool'))) THEN
					RAISE EXCEPTION 'Agent tool trace exceeds immutable allowlist';
				END IF;
				RETURN NEW;
			END;
		$$`);
		await runQuery(`CREATE TRIGGER ${escape.triggerName('nrj8n_f04_run_immutable')}
			BEFORE UPDATE OR DELETE ON ${table} FOR EACH ROW EXECUTE FUNCTION ${guard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_core_f04_state_f04');
		const rows = await runQuery<Array<{ has_data: boolean }>>(
			`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
		);
		const data: unknown = rows[0]?.has_data;
		if (typeof data !== 'boolean' || data)
			throw new Error('Agent run rollback blocked: preserve immutable encrypted history first.');
		await runQuery(`DROP TABLE ${table}`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_f04_run_guard')}()`);
	}
}
