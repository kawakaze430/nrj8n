# F06 native dedicated queue autoscaling

Feature 06 / Issue #1 now has the native versioned project API `/api/v2/nrj8n/queue-mode-worker-autoscaling/:projectId` and editor link (dedicated queue autoscaling), including list/create/read/pause/resume/reconcile and bounded authenticated SSE projection. Only configured worker actors can dispatch a persisted intent. Policy state is canonically checksummed over tenant, ID, state, version and payload, validated on every read. Intent holds immutable observed Kubernetes UID, generation and previous operation marker. The transaction rechecks native current project/role, exclusive pool assignment and licensed queue mode. Idempotency, optimistic versions, actual PostgreSQL, append-only intent history and transactional ledger are retained. Actual provider receipt including deployment UID, generation, resourceVersion and marker digest is persisted atomically with the immutable applied intent.

Set the operator-only `NRJ8N_F06_KUBERNETES` JSON with:
```json
{
  "apiBase": "https://kubernetes.default.svc",
  "tokenEnv": "NRJ8N_F06_KUBE_TOKEN",
  "bindings": [{
    "tenantId": "<actual project id>",
    "poolName": "dedicated-project-pool",
    "namespace": "nrj8n",
    "deployment": "dedicated-workers",
    "deploymentUid": "<Kubernetes Deployment UID>",
    "maxWorkers": 20,
    "allowScaleDown": false,
    "minimumGraceSeconds": 300,
    "configureActors": ["<native project admin ID>"],
    "workerActors": ["<native approved worker actor ID>"]
  }]
}
```
Use native licensed worker pools and exclusively assign the pool to this project. This reserves `jobs-dedicated-project-pool` for the owner tenant and prevents other native projects assigning or routing into it. Provision the actual worker deployment with the corresponding native queue/pool configuration and labels `nrj8n.dev/tenant` and `nrj8n.dev/queue`. Kubernetes token must be scoped by RBAC to GET/PATCH this exact Deployment; do not grant cluster-wide permissions. Configure trusted API TLS CA (e.g. process startup NODE_EXTRA_CA_CERTS), not insecure TLS. Do not expose token or K8s URL to the browser. Existing HPA/KEDA or other controllers must not concurrently manage the same replicas field; changes invalidate the provider fence. A changed deployment/UID, cross-project assignment, rolling deployment, stale or mixed queue, loss of native ACL or cap holds scaling safely. Actual native Bull waiting/active job counts and job project IDs are checked; ambiguous/mixed or >10,000 waiting+active jobs hold rather than invent counts. A bounded timestamp is used, not a client-supplied depth. Memory pressure is explicitly unknown without actual per-query telemetry.

Direct Kubernetes JSON Patch tests current resourceVersion, UID, generation and expected replicas, atomically writes a stable operation annotation and requested replicas. Lookup after a lost reply returns receipt only for the exact operation and resulting generation/desired count; unknown state holds rather than applying again. Applied means the desired scale persisted, not that new pods are ready; readiness is required before another decision. Downscaling is disabled by default and if enabled requires stable deployment, empty active/waiting queue and configured graceful termination interval (ensure actual n8n worker draining is enabled and sufficient); no live no-interruption SLA is claimed. Actual per-query memory ceiling/spill-to-disk/search benchmarks in the generic tracker belong to the query execution integration and are not certified by F06. 
Set `NRJ8N_F06_AUTO_TICK=true` only when configuration is verified. Main scheduler checks current leader every 15 seconds, uses current approved native worker identity, DB optimistic version/idempotency/lease and deployment CAS. It stops on shutdown and does not dispatch on stepdown. Manual operator reconcile and configured worker dispatch are also available. Scope config errors and unsupported host degrade rather than fake capacity.

Required GitHub Actions host PostgreSQL job includes an actual Redis service; the native fixture reads actual Bull job membership/counts and injects a Kubernetes HTTP CAS fixture. Test forces a foreign job hold, unauthorized actor rejection, genuine one scale effect with lost response and recovery, and policy checksum tamper rejection. Pure provider-fence and drain regression tests run locally and in CI. This is not a real deployed Kubernetes controller trial; live K8s scale-up/down, graceful drain, large-queue throughput, protected pool lifecycle and end-to-end editor browser/SLA must still be verified. No real cluster or cloud resources are contacted by the tests.
