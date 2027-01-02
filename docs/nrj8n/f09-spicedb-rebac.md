# F09 native SpiceDB permission boundary

The native versioned API is mounted at `/api/v2/nrj8n/r22-authzed-rebac-tenant-isolation/:projectId`. It checks current authenticated native project membership and native resource ACLs, verifies scoped PostgreSQL restrictions and exact checksums, and requires a fresh authoritative provider decision. A local allow only permits the remote check; missing, denied, corrupt, stale, conditional, malformed, timed-out or unavailable permission never allows. Administrators can create, list/read, update and revoke restrictive policies using version and idempotency keys; a revoke retains history. A bounded SSE stream rechecks membership and management scope. Read-checks bind the subject to the authenticated actor; a client cannot override identity, consistency, revision token, provider endpoint or permission evidence.

Native resource mapping supports workflow read/update/execute, credential read/update and project read/update. Management needs current project management and corresponding resource update scopes; creation requires actual subject membership. This is an explicit additional restriction service, not permission to elevate an actor who lacks native access.

## Deployment

`NRJ8N_F09_AUTHORITY` is strict versioned configuration:
```json
{"schemaVersion":1,"bindings":[{"tenantId":"project-id","endpoint":"spicedb.example.internal:443","tokenEnv":"NRJ8N_F09_TOKEN_PROJECT","caEnv":"NRJ8N_F09_CA_PROJECT"}]}
```
Set each token as a distinct secret value; optional CA is a trusted PEM. The transport is always TLS using the configured DNS endpoint and CA, bearer credential, no caller URL, hard 350 ms gRPC deadline within the 400 ms core deadline, bounded protobuf, cancellation and no hidden gRPC retries. Durable PostgreSQL failure circuit opens after five failures, holds 15 seconds, fences half-open probes with epochs. Denial/conditional results are valid responses rather than transport failures.

`deploy/spicedb/nrj8n-f09-schema.zed` defines supported resource/subject schema. Provision actual R22/OWN-19 schema and relationships through the authoritative admin process; this branch does not write live grants or claim to provision them. Both object IDs are `base64url(tenant)/base64url(localId)`; slash is required because the former period separator is invalid in the Authzed ObjectReference contract. Do not migrate a live policy graph from an older invalid namespace without an operator-reviewed map.

Wire fields are independently implemented against the official [Authzed permission API](https://github.com/authzed/api/blob/main/authzed/api/v1/permission_service.proto) and [core object API](https://github.com/authzed/api/blob/main/authzed/api/v1/core.proto); only CheckPermission is supported. An opaque revision is returned from actual provider response, never manufactured. Ignore unknown non-authorizing fields; reject duplicates, invalid enum/token/wire, oversize, caveated inconsistent allow and expired evidence. See [consistency requirements](https://authzed.com/docs/spicedb/concepts/consistency).

## Verification and remaining work

Retain original SQL and former native PostgreSQL regression tests, now including deliberately corrupted persisted restriction checksum denial. Local Node 24.24.0 parsed 13 TypeScript files (decorators removed only for syntax) and passed 20 exact codec positive/negative checks. No pinned gRPC dependency or full build locally; hosted CI must run the actual TLS fixture. New exact-wire positive and denial tests and a mounted real TLS gRPC loopback fixture exercise the actual network path, exact request bytes, bearer credential, versioned policy lifecycle, cross-tenant/source denial, conditional decisions, failure circuit, revocation and membership loss. The loopback is not a real SpiceDB graph or remote cloud test. Required actual SpiceDB deployment/schema/tuple isolation and OWN-19 acceptance, binding this decision service at existing protected resource action boundaries, authoritative R22 policy administration, outbox delivery, native editor UI, live drill and SLA remain. No ready or merge claim.
