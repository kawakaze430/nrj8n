-- Isolated PostgreSQL migration for R03-F67 (deterministic-scheduler)
-- Part of #2 (R03-F67)

CREATE TABLE IF NOT EXISTS nrj8n_deterministic_scheduler_f67 (
	id TEXT PRIMARY KEY,
	tenant_id TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	version INTEGER NOT NULL DEFAULT 1,
	payload JSONB NOT NULL,
	created_by TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	CONSTRAINT uq_f67_tenant_idempotency UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f67_tenant_updated
	ON nrj8n_deterministic_scheduler_f67 (tenant_id, updated_at DESC);
