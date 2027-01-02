-- Isolated PostgreSQL migration for R03-F77 (live-canvas-crdt)
-- Part of #2 (R03-F77)

CREATE TABLE IF NOT EXISTS nrj8n_live_canvas_crdt_f77 (
	id UUID PRIMARY KEY,
	tenant_id TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	version INTEGER NOT NULL DEFAULT 1,
	payload JSONB NOT NULL,
	created_by TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_nrj8n_live_canvas_crdt_f77_tenant_updated
	ON nrj8n_live_canvas_crdt_f77 (tenant_id, updated_at DESC);
