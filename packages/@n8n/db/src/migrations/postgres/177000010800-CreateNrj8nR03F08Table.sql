-- Isolated PostgreSQL migration for R03-F08 (replay-debugger)
-- Part of #1 (R03-F08)

CREATE TABLE IF NOT EXISTS nrj8n_core_f08_state_f08 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum CHAR(64) NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_f08_tenant_idempotency UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f08_tenant_updated
    ON nrj8n_core_f08_state_f08 (tenant_id, updated_at DESC);
