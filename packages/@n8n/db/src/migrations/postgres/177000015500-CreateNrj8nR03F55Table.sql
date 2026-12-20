-- Isolated PostgreSQL migration for R03-F55 (embedded-ipaas)
-- Part of #2 (R03-F55)

CREATE TABLE IF NOT EXISTS nrj8n_embedded_ipaas_sdks_f55 (
	id TEXT PRIMARY KEY,
	tenant_id TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	version INTEGER NOT NULL DEFAULT 1,
	payload JSONB NOT NULL,
	created_by TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_nrj8n_embedded_ipaas_sdks_f55_tenant_updated
	ON nrj8n_embedded_ipaas_sdks_f55 (tenant_id, updated_at DESC);
