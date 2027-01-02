# F02 native CloudEvents delivery

Enable the main-server leader worker with operator-managed `NRJ8N_F02_BUS_CONFIG`:

```json
{"schemaVersion":1,"tenants":[{"tenantId":"PROJECT_ID","webhook":{"url":"https://receiver.example.com/cloudevents","secretEnv":"NRJ8N_F02_WEBHOOK_SECRET_PROJECT"}}]}
```

Use a distinct 32-byte random hex secret for every configured webhook and provision the corresponding environment variable without committing it. Omit webhook to enable only the durable internal bus. Routes are bound to actual native project IDs, cannot be supplied by event payloads, and require fixed HTTPS destinations, direct SSRF-enforced transport, no redirects, five-second timeouts, bounded worker concurrency, and authenticated receipts. Unconfigured/unsupported channels are not leased; they remain queued with attempts unchanged. Internal-bus settlement atomically inserts the signed immutable inbox record along with outbox completion, usage audit, and event state. Project-authorized consumers can page the real inbox at `GET /rest/nrj8n/projects/:projectId/cloudevents-cross-platform-bus/inbox?after=0`. The last returned cursor is advanced only after processing. A tenant-local transaction lock makes the monotonic cursor safe across concurrent transactions. Internal event signatures and checksums are reverified at read. The native existing progress SSE remains available.

## Signed webhook contract

The HTTP body is the CloudEvents envelope. Deduplicate the stable `idempotency-key` (envelope ID) in the receiver before doing side effects. Let identity be the JSON array [tenant ID, job ID, event ID, integer delivery attempt, SHA-256 hex of the exact UTF-8 HTTP body]. The sender signature is HMAC-SHA256 hex over JSON.stringify(["nrj8n.cloudevents.webhook.v1", ...identity]); verify the sender before processing. The corresponding fields are in the body and x-nrj8n-tenant, x-nrj8n-job, x-nrj8n-attempt and x-nrj8n-digest headers. The receiver should return 2xx with x-nrj8n-receipt equal to HMAC-SHA256 hex over JSON.stringify(["nrj8n.cloudevents.receipt.v1", ...identity]) only after durable acceptance. An unauthenticated 2xx is not a successful delivery. Each verified external receipt is retained in the immutable tenant-scoped table in the same transaction as delivery settlement. Lost/invalid replies lead to bounded durable retry, not guessed success.

The hosted PostgreSQL integration extends the existing real lease and API checks with the internal inbox, tenant isolation, cursor replay, real protocol fixture with signed receipt and bad-receipt retry, retained external evidence, and filtered claims. This fixture is not live provider certification. Remaining work: actual gRPC bidirectional stream transport and independent native workflow trigger binding, supported NATS/Kafka alternative if selected, DLQ/native editor UI and E2E, and representative P95/5x-burst production measurements. No external deployment or latency claim.

Local validation: 606 assertions on the extracted actual webhook transport against protocol response fixtures, including exact body digest, signature, stable identity, bad/missing receipts and cross-project/channel rejection; seven TypeScript source syntax checks. Real PostgreSQL migration, integration assertions and full repository type/lint/tests require GitHub Actions.


The native versioned endpoint is now mounted at `/api/v2/nrj8n/cloudevents-cross-platform-bus/:projectId`, accepting exactly `{"schemaVersion":1,"event":{...}}` and returning versioned metadata, inbox and progress frames. The legacy REST route remains compatible. Both now recheck the current enabled project member, session generation, and project scopes, including each SSE frame. The native worker requests TypeORM's literal structured result, avoiding the hosted query-runner overload error observed in F15.
