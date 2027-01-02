# F46 native shadow-mode production replay and evaluation

The core service already persists 1,000 distinct captured events, uses bounded leases, verifies every signed receipt, computes measured comparative metrics and rejects promotion when evidence is incomplete or external writes occurred. This follow-up mounts the actual authenticated project/workflow API, signed capture/runtime authority and dedicated native comparison screen; it does not claim a real provider was deployed.

## Native routes
Base: `/api/v2/nrj8n/shadow-mode-production-replay/:projectId/:workflowId/runs`.
POST creates from a canonical 64-hex immutable candidate digest and stable `Idempotency-Key`; no caller-selected samples or metrics. GET `/:id` returns scoped progress; GET `/:id/cases?after=&limit=` returns redacted measured differences. POST `/:id/process` leases at most 20 cases for an independently configured authorized worker; POST `/:id/finalize` requires all 1,000 signed receipts. POST `/:id/decision` applies a versioned terminal decision. Native project membership, exact workflow sharing/ACL, configured action grants, request validation and distributed rate limits are mandatory.

Configure `NRJ8N_F46_AUTHORITY` with `capture`, `sandbox`, `receiptKeys`, and `bindings`. The capture and sandbox transports have separately pinned HTTPS bases, environment token references and Ed25519 public key records with SHA-256 SPKI key IDs and expiry. The sandbox's measured receipt signer belongs to a third distinct key domain. Source request `shadow/capture-latest` binds actor, workflow, candidate, latest-production-only selection, exact count, DLP-filtered opaque capture refs and stable idempotency key. Runtime `shadow/lookup` must cryptographically attest absent before replay; invalid or unavailable lookup is unknown and cannot cause writes. `shadow/execute` accepts only exact claim context, opaque input reference and deny-write/stub-only policy. Real sandbox isolation (including denied egress/credentials) and independent eval/usage instrumentation are provider requirements, not assumed from synthetic fixture metrics. All responses are signed over service, purpose, scope, principal, request digest, result and expiry, and replay receipts are separately verified.

## Integration requirements still open
- Deploy R38/F41 source and actual F45 sandbox with R38 judge and real captured metrics; verify real external side effects remain zero.
- Schedule scoped replay workers; the bounded native worker endpoint is not an always-on scheduler.
- Integrate F05 reviewed canonical deployment. Native promotion currently fails closed with 503 after passing the F46 evidence gate, instead of inventing a second registry or marking a pending deployment as applied. Complete cross-PR atomic promotion intent and confirmed receipt state before enabling production action.
- Run browser accessibility and actual provider/combined-branch acceptance; the existing real PostgreSQL proof and new API fixture are test evidence only.

UI route: `/prod-control-plane/shadow-replay`. It displays progress, side-by-side case metrics, aggregate pass-rate/cost/latency/quality/JSON validity and blocked writes, no captured input or output payload.
