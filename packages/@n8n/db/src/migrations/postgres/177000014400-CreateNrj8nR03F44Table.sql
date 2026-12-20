-- Isolated PostgreSQL migration for R03-F44 (runaway-breaker)
-- Part of #2 (R03-F44)

CREATE TABLE IF NOT EXISTS nrj8n_runaway_circuit_breakers_f44 (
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

CREATE INDEX IF NOT EXISTS idx_nrj8n_runaway_circuit_breakers_f44_tenant_updated
	ON nrj8n_runaway_circuit_breakers_f44 (tenant_id, updated_at DESC);
