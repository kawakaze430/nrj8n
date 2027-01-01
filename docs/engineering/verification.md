# nrj8n Verification Standards

Every PR targeting `master` MUST pass all 4 production layers and produce machine-verifiable evidence:

1. **Formatter & Type-Aware Linter**: `biome check --diagnostic-level=warn` with **0 errors, 0 warnings**.
2. **Strict Typecheck**: `tsc --noEmit` with **0 errors**.
3. **100% Passing Positive & Negative Test Suite**: Vitest executed with `--reporter=json --outputFile=<report.json>`, asserting **0 failures and 0 skipped/pending/todo tests**.
4. **Fail-Closed PR Evidence Gate**: `node scripts/ci/verify-pr-evidence.mjs --test-report <report.json> --files <changed_files>` MUST exit `0` (`PASSED`).

## 4-Layer Production Completion Checklist
- **Layer 1 (Real Persistence)**: Normalized PostgreSQL `IF NOT EXISTS` DDL migrations with composite `tenant_id` indexes + live DB repository classes (zero volatile in-memory `Map`/array adapters in production API routes).
- **Layer 2 (Domain Logic & Real Crypto)**: Real `node:crypto` / WebCrypto (`HMAC-SHA256`, `AES-256-GCM`, `SHA-256`, `timingSafeEqual`), zero FNV-1a/MD5, per-tenant circuit breakers (`5 fails / 30s`), adaptive rate limiters (`429`), `Idempotency-Key` dedup, optimistic locking (`409`), immutable usage ledgers, CloudEvents 1.0, and SSE `text/event-stream`.
- **Layer 3 (Real Auth & Dedicated Routes)**: Centralized fail-closed `Nrj8nAuthGuard` wired to real DB API-key lookup (`lookupHash`) and session JWT verification against validated env secrets (zero hardcoded secrets, zero spoofable headers `x-tenant-id`/`x-actor-id`/`x-actor-roles`/`x-actor-permissions`); 1 dedicated Zod-validated REST route per feature plus exact roadmap slug alias.
- **Layer 4 (Mounted Interactive UI & Regression Tests)**: Interactive Vue 3 CRUD page mounted in `packages/frontend/editor-ui/src/app/router.ts` wired via authenticated `fetch()` + full positive/negative regression tests.

## Foundation security regression gate

Run from the repository root with the pinned Node version:

```sh
node --check scripts/ci/verify-pr-evidence.mjs
node --test scripts/ci/nrj8n-foundation-regression.test.mjs
node scripts/ci/verify-pr-evidence.mjs --test-report <vitest.json> --diff <git.diff>
```

The first two commands exercise real authentication and evidence validation code without third-party dependencies. The evidence command requires individual test assertions and an explicit changed-file list or Git diff; a zero-check or missing-file result is not a pass. The native regression suite is supplemental: it does not replace lint, strict TypeScript checks, migration/real PostgreSQL tests, Redis multi-replica tests, application and browser E2E, or the full repository CI. Record the actual tested commit and merge-reference SHA and do not treat old or absent checks as verified.

## Foundation production integration check

The registered PostgreSQL migration `1796655486629-CreateNrj8nFoundationTables.ts` is discovered by the host's generated `postgresdb` migration index. The earlier raw SQL is historical, not a deployment script. The new migration refuses disconnected/forked legacy chains and refuses rollback whenever foundation data exists. Back up and explicitly migrate existing data before rollback; do not silently rewrite audit history.

Run the dependency-free regressions and ledger/query-adapter tests:

```sh
node --test scripts/ci/nrj8n-foundation-regression.test.mjs
node --test scripts/ci/nrj8n-ledger-unit.test.mjs
```

The ledger unit test uses a clearly identified test-only executor. Actual PostgreSQL test coverage is provided by the separate service-container job in `.github/workflows/nrj8n-foundation-regressions.yml`: generated migration class against real PostgreSQL, prefixed tables, 50 concurrent appends, exact persisted checksum fields, injected failure rollback, duplicate predecessor/parent rejection, and immutability. Treat that job as pending until GitHub executes it. The database CAS statement advances the head and writes the ledger atomically; it does not itself atomically bind a feature state change and an external action. Those require the host transaction/outbox composition and full end-to-end tests.

The circuit breaker now limits a half-open generation to one probe and ignores stale in-flight state updates. The local token bucket rejects invalid costs and backwards-clock refill. These are local primitives, not a distributed admission service. Do not claim multi-replica rate limits without a shared state backend.

The fork-specific full PR workflow retains the existing standalone build/test/lint, adds actual Docker and frontend declaration checks, and fails its aggregate when any required group fails, is cancelled or skips. Upstream-only jobs previously could not execute in this standalone repository. The full suite remains required; no preview or native regression alone is sufficient.
The first real PostgreSQL service check at `d2e64332a72a8a4b445d2691d75ac9163ada95c0` passed all four tests, including 50 real appends across concurrent connections, atomic failure rollback, invalid-parent/fork rejection and immutability. See Actions run 53097565060. The new shared PostgreSQL token bucket has a separate migration and real concurrent admission tests (pending exact-head CI); feature services must adopt it at their ingress. The internal host usage route requires existing project update scope, rejects spoofed headers, returns bounded usage data on PostgreSQL, and uses the shared rate limiter; actual CLI integration tests are required.

Failed full-format checks now emit a reviewable patch from the repository's pinned formatters without changing the failing verdict or committing files automatically.

Host PostgreSQL API integration: `pnpm --filter n8n test:postgres:integration:tc test/integration/nrj8n-foundation.api.test.ts --maxWorkers=1` tests the actual controller registry, project authorization, migration and PostgreSQL query adapter. SQLite integration explicitly verifies the unavailable response, not a skipped test. The PR caller requires this PostgreSQL host API suite along with native, full build/tests/lint, Docker smoke and frontend declaration evidence.
