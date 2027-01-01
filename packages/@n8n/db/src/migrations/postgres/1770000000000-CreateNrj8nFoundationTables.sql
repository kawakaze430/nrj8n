-- Historical prototype only. Do not apply this standalone SQL manually.
-- The canonical migration is postgresdb/1796655486629-CreateNrj8nFoundationTables.ts,
-- discovered by the n8n generated migration registry. It supports host prefixes,
-- serializable ledger-head CAS, chain validation and protected audit rows.
-- nrj8n Shared Foundation Tables (API Keys, Memberships, Usage Ledger)

CREATE TABLE IF NOT EXISTS nrj8n_tenant_memberships (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_nrj8n_tenant_memberships_tenant_actor UNIQUE (tenant_id, actor_id)
);
CREATE INDEX IF NOT EXISTS idx_nrj8n_tenant_memberships_actor_tenant
    ON nrj8n_tenant_memberships (actor_id, tenant_id) WHERE active = TRUE;

CREATE TABLE IF NOT EXISTS nrj8n_api_key_hashes (
    id TEXT PRIMARY KEY,
    lookup_hash CHAR(64) NOT NULL UNIQUE,
    actor_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    scopes JSONB NOT NULL DEFAULT '[]'::jsonb,
    revoked_at TIMESTAMPTZ NULL,
    expires_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_nrj8n_api_key_hashes_tenant_actor
    ON nrj8n_api_key_hashes (tenant_id, actor_id);

CREATE TABLE IF NOT EXISTS nrj8n_usage_audit_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    prev_checksum CHAR(64) NOT NULL,
    entry_checksum CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_nrj8n_usage_audit_ledger_tenant_created
    ON nrj8n_usage_audit_ledger (tenant_id, created_at DESC);
