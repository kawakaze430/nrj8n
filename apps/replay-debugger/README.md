# R03-F08 replay debugger preview

This tranche implements a fixed versioned JSON preview interpreter running in a real Node worker, with memory and wall-clock bounds, authenticated execution-reference retrieval seams, encrypted patch plans, durable preview intents, attempt evidence, and fail-closed result verification. Run the local suite with `node --test apps/replay-debugger/src/run-preview.test.mjs`.

The interpreter only accepts set/remove/assert operations over safe bounded JSON object paths; no arbitrary JS/WASM/native code, actual workflow execution, network access or operator-authorized external side effect. A worker thread is not a security boundary for arbitrary code and its memory limits are not total OS RSS or hard CPU scheduling quotas. A verified preview is **not** live replay, discarded data, or resolved DLQ work.

Remaining: bind actual F41/F57 execution journal and encrypted payload store, trusted native ACL and API, production preview scheduling and safe approved live replay via canonical F57/F42/F45 integration; actual V8/WASM/microVM isolation for untrusted plugins under the canonical scheduler, native inspector/SSE UI, versioned provider ABI and resource isolation/load SLA. Never mark complete until actual acceptance.
