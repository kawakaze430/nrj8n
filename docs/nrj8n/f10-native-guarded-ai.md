# F10 native R38 guarded AI routing

Native versioned API `/api/v2/nrj8n/r38-unified-ai-router-dlp-guardrails/:projectId` uses actual authenticated project membership, resource sharing and workflow scopes plus deployment-owned, explicit per-actor workflow grants. Creator-only list/read/cancel/output, bounded SSE, distributed project/actor rate limiting, strict request schemas and spoof-header denial. The worker is configured, leader-only and not externally dispatchable. Reservation/settlement is still the registered F10 PostgreSQL ledger; creator and worker grants are rechecked before dispatch, and unstarted revoked requests release reservations while ambiguous dispatched requests remain held for receipt reconciliation. Cached and changed-key requests are checked before DLP/quote calls. Row checksums verified on reads and transitions. The worker queue and creator listing have dedicated registered indexes.

## Provider configuration

`NRJ8N_F10_AUTHORITY` is strict versioned JSON, e.g.
```json
{"schemaVersion":1,"bindings":[{"tenantId":"project-id","workerActorId":"worker-id","requestKeyEnv":"NRJ8N_F10_REQUEST_PROJECT","grants":[{"actorId":"creator-id","workflowIds":["workflow-id"]}],"f56":{"url":"https://127.0.0.1:8443/local-dlp","tokenEnv":"NRJ8N_F10_DLP_PROJECT","publicKeyPem":"<Ed25519 public key>"},"r38":{"url":"https://r38.example.internal/router","tokenEnv":"NRJ8N_F10_R38_PROJECT","publicKeyPem":"<Ed25519 public key>"}}]}
```
Set distinct 32-byte persistent HMAC keys and service bearer secrets, trusted TLS CA and actual canonical services. `NRJ8N_F10_AUTO_TICK=true` enables native leader processing. Raw prompt and raw model output go only to the configured loopback HTTPS F56 sidecar; R38 receives a signed-guarded byte buffer with exact SHA-256 and explicit hard spend/output/deadline bounds, not original text. Sanitized output is independently guarded, signed, byte-verified, then released only to the current creator. No caller endpoint, token, model name, quote, price, raw response or synthetic model result is accepted. HTTPS redirects denied, response bodies bounded, abort/deadline enforced.

R38 adapter uses declared OWN-04 `contracts.ai.router.openai.v1` with explicit quote, budget, apply, lookup operations. The proposed F56 local-sidecar envelope is `nrj8n.f56.local-dlp.v1`. Both sign a canonical response bound to tenant, actor, exact request digest, purpose, operation, fresh nonce and expiry; model dispatch uses stable billing operation ID. These envelopes require actual canonical service implementation/compatibility; this branch does not deploy or invoke live models or submit customer data.

## Verification and remaining gates

Original SQL, isolated tests and PostgreSQL budget tests retained; additional PG assertions check replay rejects changed input before DLP call, revoking the creator before dispatch releases reserve and produces no provider action. New mounted native PostgreSQL fixture with distinct Ed25519 keys verifies remote cannot see raw input, local F56 input/output boundary, signed quote/budget/receipt, exact cost limit, guarded output, IDOR, spoof denial, changed idempotency, actual worker and invalid signature fail-closed. No real external model spend; actual provider contract, F56 NER/Qwen3Guard recall/latency, R38 hard billing idempotency and reconciliation, canonical F44/F58/F72/F20 accounting integration, overage operator recovery, native editor UI and end-to-end SLA remain. No ready or merge claim before exact-head dual green and remaining feature acceptance.

Local Node 24.24.0 parsed all 11 changed TypeScript files after removing decorators for syntax checking only. Full pinned dependency build and integration are exclusively pending GitHub Actions; no fabricated runtime acceptance.
