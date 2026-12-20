-- Isolated PostgreSQL migration for R03-F42 (llm-replay)
-- Part of #2 (R03-F42)

CREATE TABLE IF NOT EXISTS nrj8n_llm_replay_snapshots_f42 (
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

CREATE INDEX IF NOT EXISTS idx_nrj8n_llm_replay_snapshots_f42_tenant_updated
	ON nrj8n_llm_replay_snapshots_f42 (tenant_id, updated_at DESC);
