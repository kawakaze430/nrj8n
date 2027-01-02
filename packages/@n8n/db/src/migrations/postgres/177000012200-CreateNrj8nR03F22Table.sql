-- Isolated PostgreSQL migration for R03-F22 (crdt-presence)
-- Part of #1 (R03-F22)

CREATE TABLE IF NOT EXISTS nrj8n_collab_crdt_snapshots_f22 (
	id UUID PRIMARY KEY,
	tenant_id VARCHAR(128) NOT NULL,
	idempotency_key VARCHAR(256) NOT NULL,
	status VARCHAR(64) NOT NULL,
	payload_json JSONB NOT NULL,
	audit_checksum VARCHAR(64) NOT NULL,
	version INTEGER NOT NULL DEFAULT 1,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	CONSTRAINT uq_nrj8n_f22_tenant_idempotency UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_nrj8n_f22_tenant_created
	ON nrj8n_collab_crdt_snapshots_f22 (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_nrj8n_f22_tenant_status
	ON nrj8n_collab_crdt_snapshots_f22 (tenant_id, status);
