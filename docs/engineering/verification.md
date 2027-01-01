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
