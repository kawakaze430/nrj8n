-- Isolated PostgreSQL migration for R03-F31 (sovereign-bundle)
-- Part of #1 (R03-F31)

CREATE TABLE IF NOT EXISTS nrj8n_deployment_release_meta_f31 (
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

CREATE INDEX IF NOT EXISTS idx_nrj8n_deployment_release_meta_f31_tenant_updated
	ON nrj8n_deployment_release_meta_f31 (tenant_id, updated_at DESC);
