# nrj8n Security & Engineering Controls

| Control ID | Enforcement Mechanism | Verification Gate |
|---|---|---|
| `CTRL-AUTH-01` | Centralized `Nrj8nAuthGuard` with DB SHA-256 `lookupHash` API keys & HS256 JWT (`timingSafeEqual`) | `nrj8n-auth-guard.test.ts` |
| `CTRL-AUTH-02` | Hard rejection (`403`) of spoofable identity headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`) | `verify-pr-evidence.mjs` + unit tests |
| `CTRL-CRYPTO-01` | Only SHA-256, HMAC-SHA256, AES-256-GCM; FNV-1a and MD5 strictly banned | `verify-pr-evidence.mjs` |
| `CTRL-DB-01` | PostgreSQL `IF NOT EXISTS` DDL + live DB repository classes; zero in-memory `Map` adapters in production routes | `verify-pr-evidence.mjs` |
| `CTRL-CI-01` | Two-job `.github/workflows/nrj8n-verification-gate.yml` with pinned SHA actions, `step-security/harden-runner`, read-only `pull_request`, zero `continue-on-error: true` | `verify-pr-evidence.mjs` |
