import type { MigrationContext, ReversibleMigration } from '../migration-types';

/** Registered F13 rule storage and tenant-scoped event identity receipts. */
export class CreateNrj8nCloudEventsBridge1796655486713 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const table = escape.tableName('nrj8n_cloudevents_bridge_f13');
		const receipts = escape.tableName('nrj8n_f13_event_receipts');
		await runQuery(`CREATE TABLE ${table} (
			id UUID PRIMARY KEY,
			tenant_id VARCHAR(128) NOT NULL,
			idempotency_key VARCHAR(256) NOT NULL,
			status VARCHAR(64) NOT NULL CHECK (status IN ('active','paused','draining','degraded')),
			payload_json JSONB NOT NULL,
			audit_checksum CHAR(64) NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id, idempotency_key),
			CHECK (jsonb_typeof(payload_json) = 'object' AND
				payload_json ?& ARRAY['sourceEventType','targetWorkflowId','requestDigestSha256','maxRetries','deadLetterEnabled'] AND
				jsonb_typeof(payload_json->'sourceEventType') = 'string' AND
				jsonb_typeof(payload_json->'targetWorkflowId') = 'string' AND
				jsonb_typeof(payload_json->'requestDigestSha256') = 'string' AND
				(payload_json->>'requestDigestSha256') ~ '^[a-f0-9]{64}$')
		)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f13_tenant_status')}
			ON ${table} (tenant_id, status)`);
		await runQuery(`CREATE INDEX ${escape.indexName('nrj8n_f13_tenant_updated')}
			ON ${table} (tenant_id, updated_at DESC)`);
		await runQuery(`CREATE TABLE ${receipts} (
			tenant_id TEXT NOT NULL,
			event_key CHAR(64) NOT NULL,
			request_digest CHAR(64) NOT NULL,
			matched BOOLEAN NULL,
			outbox_id TEXT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			completed_at TIMESTAMPTZ NULL,
			PRIMARY KEY (tenant_id, event_key),
			CHECK ((completed_at IS NULL AND matched IS NULL AND outbox_id IS NULL) OR
				(completed_at IS NOT NULL AND matched IS NOT NULL AND
					((matched AND outbox_id IS NOT NULL) OR (NOT matched AND outbox_id IS NULL))))
		)`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		const tables = ['nrj8n_f13_event_receipts', 'nrj8n_cloudevents_bridge_f13'];
		for (const name of tables) {
			const table = escape.tableName(name);
			const rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${table}) AS has_data`,
			);
			const hasData: unknown = rows[0]?.has_data;
			if (typeof hasData !== 'boolean' || hasData) {
				throw new Error('Bridge rollback blocked: preserve rules and event receipts first.');
			}
		}
		for (const name of tables) await runQuery(`DROP TABLE ${escape.tableName(name)}`);
	}
}
