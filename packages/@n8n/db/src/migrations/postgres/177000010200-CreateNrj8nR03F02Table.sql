-- Isolated PostgreSQL migration for R03-F02 (cloudevents-bus)
-- Part of #1 (R03-F02)

CREATE TABLE IF NOT EXISTS nrj8n_core_f02_state_f02 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum CHAR(64) NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_f02_tenant_idempotency UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f02_tenant_updated
    ON nrj8n_core_f02_state_f02 (tenant_id, updated_at DESC);
