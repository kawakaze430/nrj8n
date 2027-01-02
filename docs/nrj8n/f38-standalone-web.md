# R03-F38 standalone application adapter

Issue #1 Feature 38 requires a standalone L1 web application without P3 dependencies. The existing n8n editor already includes native workflows/DAG canvas, credentials, executions, project navigation, command palette, authenticated route guards, push connection, settings and licensed native agents/worker views. Reuse these rather than introduce a parallel mock application or duplicate auth routes.

## Added
* Native workspace home at `/nrj8n/workspace` with project selector, responsive native navigation, onboarding checklist, existing command palette guidance, and explicit degraded banner. The aliases `/workflows`, `/executions`, `/credentials` already exist; add guarded `/ai-agents` and `/admin/queues` aliases. Real native module/license and resource permission gates remain authoritative.
* Exact authenticated `GET /api/v2/session/bootstrap?projectId=...` and PATCH persisted project/user preferences. Native project scope and actual user ID, not spoofable headers or request-supplied identity. PostgreSQL migration, strict schemas, optimistic version CAS, idempotency, transaction audit and CloudEvents. Browser responses are checked against the selected project; late responses cannot populate another workspace, failures roll back optimistic preference state. No fabricated LCP/CLS/INP or accessibility evidence.
* If the migration or sibling services are unavailable, native workspace navigation remains usable and the status is explicit. Static no-sibling deployment does not claim R16 flags hydrated, R05 shell adopted or R20 billing enabled.

## Verification
Real host session and migrated PostgreSQL tests verify native project IDOR, per-user isolation, malformed telemetry rejection, durable preference CAS and idempotency. Frontend response-validation tests and local executable parser checks verify exact project, allowed routes and invalid preference states.

## Remaining production acceptance
Integrate canonical R05 shell/tokens, R16 flags, R20 subscription and billing and R08/R22/R38 dependencies. Native existing features do not by themselves prove CRDT collaboration, time-travel/DLQ, E2EE vault, complete SSO/passkeys or live event stream targets. Run real browser Playwright/Axe WCAG 2.2 AA across authenticated routes and measure actual LCP <1.2s, CLS <0.05, INP <100ms and <2-minute onboarding; no such benchmark is claimed by this patch.
