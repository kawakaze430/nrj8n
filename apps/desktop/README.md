# NRJ8N desktop offline primitives (F39)

**This is not a releasable native desktop application.** The current tranche implements the offline document store and the versioned encrypted delta contract, not an Electron/Tauri shell or n8n execution runtime.

## What is real

- `src/offline_store/desktop-store.mjs` uses Node's SQLite engine, WAL, FULL synchronous commits and an atomic document/journal transaction. The default mode is air-gapped; CRUD works with no account, network, or cloud dependency.
- Workflow document bodies are AES-256-GCM encrypted with a key supplied by a trusted local vault, bound to profile/device/document/operation identity. Metadata, SQLite headers and indexes are **not** encrypted (not SQLCipher). A private app-data path and OS vault are required for production.
- Local optimistic revisions, monotonic operation sequence, authenticated-transport-only receipt application, recoverable conflicts, explicit keep-local rebase, and encrypted remote snapshot import without overwriting pending or conflicted edits.
- Allowlisted local command dispatcher in `src/native_bridge/local-commands.mjs`. Renderer cannot invoke transport, vault, arbitrary IPC or shell operations; real R10/R11 shell still must bind the dispatcher with origin/session isolation.
- Shared strict delta/receipt schema in `packages/core/src/prod-batch-8/features/r03-f39-desktop-protocol.ts`.
- Real PostgreSQL encrypted document/immutable per-device receipt store, transactional version and conflict decisions, stable operation identity, scoped outbox intent. An accepted receipt means **accepted to the sync store**, not applied or executed by the native n8n workflow engine.

Run the dependency-free local suite from the repository root:

```sh
node --test apps/desktop/src/offline_store/desktop-store.test.mjs
```

CI uses the exact repository-pinned Node version on Linux, Windows and macOS. The tests exercise actual SQLite persistence, ciphertext integrity, offline CRUD, conflict resolution, remote snapshot import and abrupt process termination with committed/uncommitted work. This is not a physical power-loss or installer certification test.

## Remaining production integration

- R10/R11 COL-22 signed native shell, typed IPC binding, tray, hotkeys, notifications, signed updater, OS keychain/R08 shared profile key provisioning and rotation. Never expose vault keys to the web renderer.
- Full-database encryption / SQLCipher if metadata confidentiality is required; private platform app-data directories.
- Native n8n runner, real local execution/debugging, filesystem triggers, cron, webhook tunnel, credential bindings and offline workflow execution acceptance.
- Authenticated host routes, actual project/workflow ReBAC for device and document operations, TLS 1.3 certificate pinning by trusted transport, device revocation, rate limits, durable transport retry and reconnect.
- Actual n8n workflow repository application of accepted encrypted documents through R08-authorized decrypt/validation, conflict-diff UI, and cross-device shared key distribution. Store receipt is not proof that a workflow is activated or executed.
- Package and notarize Windows/macOS/Linux installers; measure cold launch, idle RAM, offline suite and power-loss recovery. No client-provided keychain flag or performance number is trusted.

Do not duplicate canonical R10/R11 updater or R08 vault implementation. Continue in F39 branch until actual native and hosted acceptance tests pass.
