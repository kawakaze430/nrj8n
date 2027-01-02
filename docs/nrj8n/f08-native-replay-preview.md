# F08 native replay capture and preview

This branch adds a production-host binding for the fixed deterministic JSON preview, **not live retry or arbitrary executable-code isolation**. No operation sends workflow traffic or modifies the original execution.

## Configuration and boundaries

PostgreSQL only. Set `NRJ8N_F08_AUTHORITY` to a strict deployment-owned configuration:

```json
{"schemaVersion":1,"bindings":[{"tenantId":"project-id","workerActorId":"member-id","keyEnv":"NRJ8N_F08_KEY_PROJECT"}]}
```

Each referenced environment value must be a distinct persistent 32-byte hex key; do not rotate without a historical decryption plan. The worker account needs active native project membership, project update, workflow update and execution read scopes. The API actor must independently have these scopes. Set `NRJ8N_F08_AUTO_TICK=true` on the leader to consume the F08 outbox; no public route can dispatch a worker on behalf of another actor.

`POST /api/v2/nrj8n/replay-dead-letter-debugger/:projectId` takes a version-1 workflow/execution reference and optional resource bounds, never client-supplied payload, actor, status, hash or credentials. It confirms a current native failed (error/crashed) database-backed execution in that workflow and project. The host caps persisted execution and workflow bytes before retrieval, rejects cyclic/excessive decoded graphs, applies the native execution redaction policy with redaction requested, and previews only the resulting `resultData` projection. This is intentionally not the raw full execution state, binary data, editor session, credentials, filesystem/S3 artifacts or a native retry. The immutable capture records its server-derived checksum; if the payload or access changes, it becomes unavailable rather than silently substituting a new payload.

Creator-only list/read, idempotent versioned PATCH preview intent and bounded authenticated SSE expose metadata/verified digests, never raw input or encrypted plan. The worker independently checks its own and creator's current access and matching source digest, runs only the fixed interpreter in a separate worker with a blank environment, limited V8 heap/stack, wall deadline and termination, and verifies the result before committing attempt evidence. Authorization is rechecked at finalization. Creator index is a new migration; original migration and prior tests are preserved. No arbitrary JavaScript or real external effect is accepted.

## Verification

Existing worker and PostgreSQL integration tests remain, extended with bounded graph cases and native mounted API/actual worker tests for forged source, wrong workflow/tenant, success status, idempotency conflicts, same-project IDOR, encrypted patches, verified result, immutable original execution, stream metadata and revoked worker. Local Node 24.24.0: four actual fixed-worker/crypto/graph tests passed (zero skipped); 18 extracted canonical checks passed; a locally type-stripped CommonJS copy of the production native worker passed five actual worker/isolation/negative checks; 12 TS syntax checks passed (decorators omitted for syntax only). Pinned Node 26/pnpm, Biome and full dependencies are not available locally. GitHub Actions is authoritative; no claim of full hosted success on the new head before results. 

## Remaining acceptance

F41/F57 canonical execution journal / durable payload adapter and versioned lens compatibility, non-database artefact support under native permissions, native editor inspector, approved actual live replay through F57/F42/F45, arbitrary-code sandbox and hard OS CPU/memory quotas where required, measured isolate cold start (<20 ms) and fallback (<500 ms), OWN-05 end-to-end contract acceptance. Do not mark ready until in-repo gaps are closed and exact-head Full and Foundation CI are green. Unprovisioned external environments alone are not a blocker after the production code and required tests are complete.
