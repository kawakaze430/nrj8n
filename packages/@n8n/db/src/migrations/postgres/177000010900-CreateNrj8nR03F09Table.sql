-- Isolated PostgreSQL migration for R03-F09 (authzed-rebac)
-- Part of #1 (R03-F09)

CREATE TABLE IF NOT EXISTS nrj8n_reliability_incidents_f09 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    audit_checksum CHAR(64) NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_f09_tenant_idempotency UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f09_tenant_updated
    ON nrj8n_reliability_incidents_f09 (tenant_id, updated_at DESC);
