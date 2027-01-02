# R03-F37 — bilateral federation and data marketplace control plane

Matches issue #1 Feature 37 with a real PostgreSQL migration, authenticated API, immutable signed publications and versioned partner negotiation. The control plane is the canonical owner for marketplace link consent; F76 may use these links rather than build a competing consent system.

## Security model and API
The native host exposes `/api/v2/nrj8n/cross-org-federated-sharing-data-marketplace/:projectId/:ownerTenantId/:listingId`. Project ID is authorized by the normal n8n project-scope middleware; spoofed tenant or actor headers are rejected. Each operation additionally checks deployment-owned relationship grants for its actor, owner, consumer and listing.

* The publisher signs a strict Ed25519 listing revision, allowed partner IDs, resource and schema references, expiry and offered capabilities. A separate trusted R22 approval signs its exact digest and authenticated actor/workspace. Consumer acceptance has its own signed nonce, exact listing digest, verified partner identity, explicit desired capability versions and R22 approval. No absent signature, self-federation, caller-provided simulated measurement or incompatible capability can activate a link.
* Negotiation computes the deterministic intersection of publisher and consumer versions supported locally (v1) and the smaller maximum unit count. The recorded local negotiation duration is measured, not an end-to-end 50 ms production SLA.
* Catalog responses return only scoped safe listing metadata, not data resource references or credential grants. When a trusted authority reports temporary unavailability, a freshly persisted, non-revoked listing can serve metadata only for five minutes. Known revocation always overrides fallback. New links and data access fail closed.
* A link is tied to one immutable listing revision. Supersession, expiry, suspension or revocation prevents use. Neither party can silently expand negotiated rights or re-enable a revoked link.
* Data requests are bounded by negotiated capability and units, require an exact R22 approval and an R08 grant tied to the operation digest, and enqueue an opaque one-time access ticket. Only an authorized owner-side native worker may consume it. A consumer never receives the provider grant. The actual provider must revalidate the grant and use the stable operation reference for idempotency before any remote side effect.
* CloudEvents and usage audit accompany mutations. Rollback refuses to delete signed consent, link or ticket evidence.

## Native deployment
The optional `NRJ8N_FEDERATION_AUTHORITY` limit is 512 KiB. The strict deployment-owned config contains explicit relationship grants, per-tenant and per-purpose Ed25519 public keys with expiry/state, exact R22 consent status and exact R08 access grant bindings. It accepts no private signing keys and cannot be written through the API. Missing configuration is a 503, not a simulated success.

This static adapter is suitable for controlled integration and pre-provisioned policies; production must replace/synchronize it with live R08 and R22 services and real cross-org identity/key revocation. No provider data or funds are moved by this branch. Dataset transport, subscription delivery, workflow invocation, metered billing settlement and end-to-end latency/chaos evidence remain external integration work.

## Verification
`nrj8n-f37.test.ts` exercises the migrated PostgreSQL bilateral publication, signature and consent validation, capability negotiation, nonce replay, tenant isolation, native grants, one-time tickets, revocation, cached safe metadata and immutable evidence. `nrj8n-f37-api.test.ts` exercises actual host routes and independently authenticated projects. No end-to-end remote provider or billing claim is made.
