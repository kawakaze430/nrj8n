# F05 canonical native GitOps integration
This branch extends the existing signed, encrypted revision registry and durable promotion outbox. F53 uses the same native canonical registry via the four scoped bridge routes, not a second revision or deployment database.

## Configuration and trust boundaries

Set `NRJ8N_F05_AUTHORITY` to a JSON configuration object with `revisionPrivateKeyEnv`, `bridgePrivateKeyEnv`, `encryptionKeyEnv`, `revisionKeys`, `policy`, `deploy`, and `bindings`. Use distinct Ed25519 trust domains; secrets are environment references, not request fields. The revision and bridge signing keys are separate; the policy and deployment services have independent pinned public keys and HTTPS URLs. Each binding identifies the exact tenant/project, workflow, scoped server token, allowed native actor actions/environments, repository/artifact path, reviewer identities/quorum and pinned check application IDs. Native project and workflow permissions remain mandatory. No configuration means fail closed.

The native user endpoints create revisions, list verified metadata, submit a staging promotion and stream its durable state. Raw bridge endpoints below return the canonical response wire expected by F53:
- `POST /api/v2/nrj8n/gitops-workflow-versioning/bridge/revision/read`
- `POST /api/v2/nrj8n/gitops-workflow-versioning/bridge/export/authorize`
- `POST /api/v2/nrj8n/gitops-workflow-versioning/bridge/promotion/queue`
- `POST /api/v2/nrj8n/gitops-workflow-versioning/bridge/revision/import`

Only the scoped configured bridge token plus current actor ACL and policy can read the protected definition. Production queues require matching signed canonical revision, staged revision, independent current review evidence and exact policy authorization. The promotion row binds immutable review evidence. Dispatch rechecks the native authorization and independent review; a signed deployment CAS receipt for the exact operation and revision is required before the environment head can advance. Replayed refreshed review observations do not make duplicate operations; changed decision evidence does not reuse the prior idempotency key.

## Remaining deployment gates
The provider services must actually implement and verify schema/lint/security, R22 promotion/export decisions, current review/head and artifact evidence, and real deployment CAS. The bridge exposes no public dispatch or production bypass. A scoped native deployment worker can call `POST /api/v2/nrj8n/gitops-workflow-versioning/workers/:projectId/dispatch` only with configured read/deploy and actual workflow rights. A privileged scheduler still must call this bounded endpoint. `POST /:projectId/:workflowId/revisions/:id/rollback` accepts exact independent review evidence and an idempotency key. The rollback action is immutable governance metadata, revalidated before deployment; core requires a verified ancestor and exact active-head CAS. The ordinary production promote route remains denied. New fixtures exercise signed staging deployment and independently reviewed production rollback; no live provider deployment is claimed. Native editor UI and actual provider configuration, live provider/rollback and cross-PR combined CI are still outstanding. The integration fixtures use real migrated PostgreSQL and the native router with signed policy fixtures; they are not live provider evidence.
