-- Isolated PostgreSQL migration for R03-F14 (hybrid-search)
-- Part of #1 (R03-F14)

CREATE TABLE IF NOT EXISTS nrj8n_hybrid_search_index_f14 (
	id UUID PRIMARY KEY,
	tenant_id VARCHAR(128) NOT NULL,
	idempotency_key VARCHAR(256) NOT NULL,
	status VARCHAR(64) NOT NULL,
	payload_json JSONB NOT NULL,
	audit_checksum CHAR(64) NOT NULL,
	version INTEGER NOT NULL DEFAULT 1,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	CONSTRAINT uq_nrj8n_f14_tenant_idem UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_nrj8n_f14_tenant_status ON nrj8n_hybrid_search_index_f14 (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_nrj8n_f14_tenant_updated ON nrj8n_hybrid_search_index_f14 (tenant_id, updated_at DESC);
