# nrj8n Incident Response & Failure Modes

## Severity & Escalation
- **SEV-1 (Data Loss / Auth Bypass / Cross-Tenant IDOR)**: Immediate rollback, rotate `NRJ8N_AUTH_JWT_SECRET`, revoke affected `user_api_keys` rows, and audit immutable usage/audit ledgers.
- **SEV-2 (Circuit Breaker Open / Degraded Downstream Pool)**: Automatic `[SES-2]` deterministic fallback activates after 5 consecutive failures in 30s; probe `/healthz` every 15s and alert on-call.
- **SEV-3 (Elevated 429 Rate Limits / Elevated Latency)**: Inspect per-tenant token bucket exhaustion and PostgreSQL query plans on `(tenant_id, idempotency_key)` indexes.

## Fail-Closed Guarantees
- Missing or short (`< 32` chars) `NRJ8N_AUTH_JWT_SECRET` fails startup immediately.
- Requests containing spoofable headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`) are rejected with `403 SPOOFED_IDENTITY_HEADER`.
- Optimistic lock version conflicts return `409 VERSION_CONFLICT` without mutating state.
