-- Isolated PostgreSQL migration for R03-F75 (edge-webhook-responder)
-- Part of #2 (R03-F75)

CREATE TABLE IF NOT EXISTS nrj8n_edge_webhook_responder_f75 (
	id TEXT PRIMARY KEY,
	tenant_id TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	version INTEGER NOT NULL DEFAULT 1,
	payload JSONB NOT NULL,
	created_by TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	CONSTRAINT uq_f75_tenant_idempotency UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f75_tenant_updated
	ON nrj8n_edge_webhook_responder_f75 (tenant_id, updated_at DESC);
