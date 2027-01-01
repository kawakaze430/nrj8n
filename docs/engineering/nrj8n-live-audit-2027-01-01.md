# NRJ8N live repository audit and production handoff

**Audit date:** 2027-01-01 UTC. **Repository:** `kawakaze430/nrj8n`. **Canonical base:** `master`. **Foundation:** [#3](https://github.com/kawakaze430/nrj8n/pull/3), branch `prod/foundation-80pr`. **Master SaaS tracker:** [#85](https://github.com/kawakaze430/nrj8n/issues/85). **Original requirements:** #1 and #2; historical handoff #4.

## Executive inventory

| Item | Initial live audit |
|---|---:|
| Open issues | 3 (#1, #2, #4) |
| Closed issues | 0 |
| Open PRs | 81 |
| Closed/merged PRs | 0 |
| Feature PRs | 80 (#5–#84) |
| Unique feature paths | 240 |
| Unique feature DDL tables | 80 |
| Unclaimed original feature IDs | 0 |
| Exact duplicate feature IDs / shared changed files | 0 / 0 |

All 80 feature commits shared the initial foundation `0618d39b70350037cf77826ac2ecf2dd63080137` and each added three files: isolated domain module, raw SQL DDL, and isolated test. The 240 defined tests are **source-only checks**, not measured behavior or acceptance. GitHub initially returned 0 check-runs and combined statuses and no submitted reviews at the audited heads. Text mergeability is not tested production readiness. #1 and #2 map to all feature PRs, #4 is documentation; #85 contains newly identified integration and SaaS launch tasks.

## Duplicate/overlap comparison

There are no closed donors or exact feature duplicates. Preserve every feature PR. The following groups have related responsibilities, so the verdict is **HYBRID / SALVAGE RECOMMENDED**: converge shared infrastructure, retain distinct user-facing scopes. Actual diffs contain the named service/algorithm seams, but all feature branches have the same three superficial source-only test definitions; there is no tested runtime winner, and no automatic closure or cherry-pick is justified.

| Boundary | Related PRs | Proposed canonical shared owner | Implementation comparison / salvage |
|---|---|---|---|
| Durable workflow and checkpoints | #5, #45, #55, #46 | #45 | F01 DAG compiler, F41 journal and step ordering, F51 encrypted handoff, F42 replay interceptor. Use a single F41 append-only journal with F01 compilation and F42/F51 adapters. |
| Events, dedup and edge delivery | #6, #17, #54, #67, #79 | #54 | F02 transport seam, F13 bridge rule dispatch, F50 signed portfolio events/JetStream seam, F63 semantic dedup, F75 edge ingress. One event envelope, durable outbox, dedup namespace and transport. |
| Human approvals | #7, #58, #84 | #7 | F03 decision principal and decide method, F54 channel/card payload, F80 promotion flag. F03 approval state, signed F54 delivery, F80 consumer; no arbitrary approver text. |
| MCP and agents | #8, #16, #52, #63, #84, #39, #73 | #16 | F04 R38 route/tool trace, F12 contract service, F48 typed discovery, F59 DAG synthesis, F35 plan validation, F69 vote state, F80 NL execution. F12 versioned contract registry and F01/F41 execution shared. |
| GitOps and version registry | #9, #57, #70 | #9 | F05 transition/Git sync, F53 graph and PR branch, F66 package semver. One workflow revision identity and promotion/rollback, distinct preview and package registry. |
| Queue admission and budgets | #10, #62, #76, #48 | #62 | F06 autoscale, F58 rate governor, F72 fair-share policy, F44 step/cost breaker. One atomic distributed admission counter and pre-side-effect budget check. |
| Credentials and authorization | #11, #13, #22, #47, #59 | #47 | F07 vault broker, F09 remote ReBAC, F18 AES-GCM, F43 scoped token signing, F55 embedded OAuth. F09 policy, F43 capabilities, F07/R08 vault; no parallel credential store. |
| Replay and safe DLQ recovery | #12, #46, #50, #61, #69, #75 | #46 | F08 replay, F42 interception, F46 shadow evaluation, F57 DLQ, F65 schema drift, F71 capture/fuzz. Reuse F41 journal and F42 cache; operator actions need dry run, idempotency and redaction. |
| AI policy and DLP/cost | #14, #51, #60, #83, #82 | #14 | F10 scanAndRedactDlp/R38 route, F56 vault tokenization, F47 rule synthesis, F79 model policy, F78 topology advisor. Shared DLP contract and F46 benchmark; no guessed savings. |
| Metering and accounting | #15, #24, #48, #68, #78, #51 | #15 | F11 telemetry event, F20 Stripe signature, F64 span rollup, F44 thresholds, F74 cents ledger, F47 costs. Canonical usage event identity and billing reconciliation. |
| Search, graph and CDC | #18, #32, #56, #69 | #56 | F14 reciprocal-rank fusion, F28 traversal, F52 CDC source allowlist, F65 drift. One ACL-tagged ingest pipeline with R24/R42 adapters. |
| Storage, residency and deployment | #21, #40, #65, #35, #72 | #65 | F17 shard/backup, F36 topology, F61 region pins, F31 OCI digest, F68 operator policy. Enforce resident execution and storage; distinct deploy/backup controls. |
| Streaming and edge performance | #25, #66, #79 | #66 | F21 latency and SSE, F62 chunk/memory bounds, F75 webhook response. Shared backpressure, cancellation and storage IO. |
| Collaboration | #26, #81 | #26 | F22 mergeStateVectors, F77 comments/canvas. R11 causal state is canonical; F77 UI projection, not a competing CRDT. |
| Enterprise audit and identity | #31, #74 | #74 | F27 SCIM mapping/audit chain, F70 chain export. One immutable audit store; F27 identity mapping and F70 export. |
| Sandbox extensions | #36, #49 | #49 | F32 capability/signature checks, F45 isolated executor. F45 runner, F32 signed plugin policy; real escape tests. |
| Federated sharing | #41, #80 | #41 | F37 signed handshake, F76 workspace graph/policy. F37 identity/consent, F76 mesh execution, shared revocation. |
| Product surfaces | #42, #43, #44, #59, #38 | #42 | F38 web, F39 desktop, F40 platform, F55 embed, F34 PWA. One authenticated application and SDK, no disconnected clone. |

## Directly updated handoffs

All 80 feature PR bodies received the live handoff marker `nrj8n-live-audit-2027-01-01`: exact diff files, domain exports, source-only tests, linked acceptance target, historical task reconciliation, overlap verdict, live PostgreSQL/CLI/Vue/E2E, security and performance gates. #3 and #4 were updated; #85 contains the ordered launch roadmap. Individual original feature commits remain unchanged; the owner retains all merge decisions.

| Feature | PR | Domain file (observed added lines) | DDL table | Tests defined |
|---|---|---|---|---:|
| F01 | #5 | `packages/core/src/prod-batch-1/features/r03-f01-durable-dag.ts` (308) | `nrj8n_core_f01_state_f01` | 3 |
| F02 | #6 | `packages/core/src/prod-batch-1/features/r03-f02-cloudevents-bus.ts` (226) | `nrj8n_core_f02_state_f02` | 3 |
| F03 | #7 | `packages/core/src/prod-batch-1/features/r03-f03-hitl-approvals.ts` (356) | `nrj8n_core_f03_state_f03` | 3 |
| F04 | #8 | `packages/core/src/prod-batch-1/features/r03-f04-langchain-mcp.ts` (455) | `nrj8n_core_f04_state_f04` | 3 |
| F05 | #9 | `packages/core/src/prod-batch-1/features/r03-f05-gitops-versioning.ts` (391) | `nrj8n_core_f05_state_f05` | 3 |
| F06 | #10 | `packages/core/src/prod-batch-2/features/r03-f06-queue-mode.ts` (251) | `nrj8n_core_f06_state_f06` | 3 |
| F07 | #11 | `packages/core/src/prod-batch-2/features/r03-f07-credential-vault.ts` (245) | `nrj8n_core_f07_state_f07` | 3 |
| F08 | #12 | `packages/core/src/prod-batch-2/features/r03-f08-replay-debugger.ts` (344) | `nrj8n_core_f08_state_f08` | 3 |
| F09 | #13 | `packages/core/src/prod-batch-2/features/r03-f09-authzed-rebac.ts` (442) | `nrj8n_reliability_incidents_f09` | 3 |
| F10 | #14 | `packages/core/src/prod-batch-2/features/r03-f10-ai-router-dlp.ts` (428) | `nrj8n_ai_routing_traces_f10` | 3 |
| F11 | #15 | `packages/core/src/prod-batch-3/features/r03-f11-telemetry-metering.ts` (230) | `nrj8n_telemetry_metering_f11` | 3 |
| F12 | #16 | `packages/core/src/prod-batch-3/features/r03-f12-mcp-tool-contract.ts` (275) | `nrj8n_mcp_tool_contracts_f12` | 3 |
| F13 | #17 | `packages/core/src/prod-batch-3/features/r03-f13-cloudevents-bridge.ts` (380) | `nrj8n_cloudevents_bridge_f13` | 3 |
| F14 | #18 | `packages/core/src/prod-batch-3/features/r03-f14-hybrid-search.ts` (312) | `nrj8n_hybrid_search_index_f14` | 3 |
| F15 | #19 | `packages/core/src/prod-batch-3/features/r03-f15-ci-regression.ts` (411) | `nrj8n_ci_regression_runs_f15` | 3 |
| F16 | #20 | `packages/core/src/prod-batch-4/features/r03-f16-frozen-sdk.ts` (250) | `nrj8n_frozen_sdk_contracts_f16` | 3 |
| F17 | #21 | `packages/core/src/prod-batch-4/features/r03-f17-storage-partitioning.ts` (250) | `nrj8n_storage_partition_catalog_f17` | 3 |
| F18 | #22 | `packages/core/src/prod-batch-4/features/r03-f18-zk-e2ee-vault.ts` (407) | `nrj8n_zk_e2ee_vault_f18` | 3 |
| F19 | #23 | `packages/core/src/prod-batch-4/features/r03-f19-importer-templates.ts` (362) | `nrj8n_importer_templates_f19` | 3 |
| F20 | #24 | `packages/core/src/prod-batch-4/features/r03-f20-stripe-billing.ts` (335) | `nrj8n_stripe_billing_metering_f20` | 3 |
| F21 | #25 | `packages/core/src/prod-batch-5/features/r03-f21-edge-caching.ts` (307) | `nrj8n_perf_benchmark_runs_f21` | 3 |
| F22 | #26 | `packages/core/src/prod-batch-5/features/r03-f22-crdt-presence.ts` (302) | `nrj8n_collab_crdt_snapshots_f22` | 3 |
| F23 | #27 | `packages/core/src/prod-batch-5/features/r03-f23-embedded-analytics.ts` (451) | `nrj8n_report_schedules_f23` | 3 |
| F24 | #28 | `packages/core/src/prod-batch-5/features/r03-f24-pdf-export.ts` (361) | `nrj8n_document_export_jobs_f24` | 3 |
| F25 | #29 | `packages/core/src/prod-batch-5/features/r03-f25-feature-flags.ts` (389) | `nrj8n_experiment_assignments_f25` | 3 |
| F26 | #30 | `packages/core/src/prod-batch-6/features/r03-f26-branded-email.ts` (377) | `nrj8n_comms_delivery_log_f26` | 3 |
| F27 | #31 | `packages/core/src/prod-batch-6/features/r03-f27-sso-scim-audit.ts` (376) | `nrj8n_enterprise_scim_sync_f27` | 3 |
| F28 | #32 | `packages/core/src/prod-batch-6/features/r03-f28-lightrag-graph.ts` (442) | `nrj8n_graph_sync_entities_f28` | 3 |
| F29 | #33 | `packages/core/src/prod-batch-6/features/r03-f29-voice-tts.ts` (318) | `nrj8n_audio_media_sessions_f29` | 3 |
| F30 | #34 | `packages/core/src/prod-batch-6/features/r03-f30-neural-ocr.ts` (352) | `nrj8n_ocr_extraction_jobs_f30` | 3 |
| F31 | #35 | `packages/core/src/prod-batch-7/features/r03-f31-sovereign-bundle.ts` (294) | `nrj8n_deployment_release_meta_f31` | 3 |
| F32 | #36 | `packages/core/src/prod-batch-7/features/r03-f32-plugin-runtime.ts` (335) | `nrj8n_installed_extensions_f32` | 3 |
| F33 | #37 | `packages/core/src/prod-batch-7/features/r03-f33-i18n-rtl.ts` (350) | `nrj8n_i18n_override_bundles_f33` | 3 |
| F34 | #38 | `packages/core/src/prod-batch-7/features/r03-f34-offline-pwa.ts` (342) | `nrj8n_mobile_sync_cursors_f34` | 3 |
| F35 | #39 | `packages/core/src/prod-batch-7/features/r03-f35-autonomous-agent.ts` (353) | `nrj8n_autonomous_agent_runs_f35` | 3 |
| F36 | #40 | `packages/core/src/prod-batch-8/features/r03-f36-geo-replication.ts` (306) | `nrj8n_regional_shard_directory_f36` | 3 |
| F37 | #41 | `packages/core/src/prod-batch-8/features/r03-f37-federated-sharing.ts` (349) | `nrj8n_ecosystem_federation_links_f37` | 3 |
| F38 | #42 | `packages/core/src/prod-batch-8/features/r03-f38-standalone-web.ts` (291) | `nrj8n_web_workspace_sessions_f38` | 3 |
| F39 | #43 | `packages/core/src/prod-batch-8/features/r03-f39-standalone-desktop.ts` (343) | `nrj8n_desktop_sync_state_f39` | 3 |
| F40 | #44 | `packages/core/src/prod-batch-8/features/r03-f40-platform-integration.ts` (373) | `nrj8n_platform_integration_bindings_f40` | 3 |
| F41 | #45 | `packages/core/src/prod-batch-9/features/r03-f41-durable-execution.ts` (333) | `nrj8n_execution_journal_f41` | 3 |
| F42 | #46 | `packages/core/src/prod-batch-9/features/r03-f42-llm-replay.ts` (275) | `nrj8n_llm_replay_snapshots_f42` | 3 |
| F43 | #47 | `packages/core/src/prod-batch-9/features/r03-f43-capability-credentials.ts` (338) | `nrj8n_step_capability_tokens_f43` | 3 |
| F44 | #48 | `packages/core/src/prod-batch-9/features/r03-f44-runaway-breaker.ts` (423) | `nrj8n_runaway_circuit_breakers_f44` | 3 |
| F45 | #49 | `packages/core/src/prod-batch-9/features/r03-f45-code-sandboxes.ts` (309) | `nrj8n_isolated_code_sandboxes_f45` | 3 |
| F46 | #50 | `packages/core/src/prod-batch-10/features/r03-f46-shadow-eval.ts` (307) | `nrj8n_shadow_eval_runs_f46` | 3 |
| F47 | #51 | `packages/core/src/prod-batch-10/features/r03-f47-ai-cost-compiler.ts` (282) | `nrj8n_ai_cost_compilations_f47` | 3 |
| F48 | #52 | `packages/core/src/prod-batch-10/features/r03-f48-mcp-typed-nodes.ts` (298) | `nrj8n_mcp_typed_nodes_f48` | 3 |
| F49 | #53 | `packages/core/src/prod-batch-10/features/r03-f49-tier1-connectors.ts` (306) | `nrj8n_tier1_connector_health_f49` | 3 |
| F50 | #54 | `packages/core/src/prod-batch-10/features/r03-f50-cloudevents-bus.ts` (342) | `nrj8n_cloudevents_portfolio_bus_f50` | 3 |
| F51 | #55 | `packages/core/src/prod-batch-11/features/r03-f51-agent-handoff.ts` (382) | `nrj8n_agent_checkpoint_handoffs_f51` | 3 |
| F52 | #56 | `packages/core/src/prod-batch-11/features/r03-f52-cdc-ingestor.ts` (324) | `nrj8n_cdc_stream_batches_f52` | 3 |
| F53 | #57 | `packages/core/src/prod-batch-11/features/r03-f53-gitops-workflow.ts` (535) | `nrj8n_gitops_workflow_branches_f53` | 3 |
| F54 | #58 | `packages/core/src/prod-batch-11/features/r03-f54-hitl-approval-cards.ts` (409) | `nrj8n_hitl_approval_cards_f54` | 3 |
| F55 | #59 | `packages/core/src/prod-batch-11/features/r03-f55-embedded-ipaas.ts` (548) | `nrj8n_embedded_ipaas_sdks_f55` | 3 |
| F56 | #60 | `packages/core/src/prod-batch-12/features/r03-f56-dlp-redaction.ts` (348) | `nrj8n_dlp_redaction_pipes_f56` | 3 |
| F57 | #61 | `packages/core/src/prod-batch-12/features/r03-f57-dlq-triage.ts` (296) | `nrj8n_dlq_error_triage_f57` | 3 |
| F58 | #62 | `packages/core/src/prod-batch-12/features/r03-f58-rate-governor.ts` (323) | `nrj8n_distributed_rate_governor_f58` | 3 |
| F59 | #63 | `packages/core/src/prod-batch-12/features/r03-f59-nl-dag-synthesizer.ts` (411) | `nrj8n_nl_dag_synthesizer_f59` | 3 |
| F60 | #64 | `packages/core/src/prod-batch-12/features/r03-f60-browser-actuation.ts` (405) | `nrj8n_browser_actuation_r15_f60` | 3 |
| F61 | #65 | `packages/core/src/prod-batch-13/features/r03-f61-region-pinning.ts` (257) | `nrj8n_region_residency_pins_f61` | 3 |
| F62 | #66 | `packages/core/src/prod-batch-13/features/r03-f62-streaming-iterator.ts` (274) | `nrj8n_streaming_file_iterators_f62` | 3 |
| F63 | #67 | `packages/core/src/prod-batch-13/features/r03-f63-semantic-dedup.ts` (306) | `nrj8n_semantic_event_dedup_f63` | 3 |
| F64 | #68 | `packages/core/src/prod-batch-13/features/r03-f64-otel-attribution.ts` (333) | `nrj8n_otel_cost_attribution_f64` | 3 |
| F65 | #69 | `packages/core/src/prod-batch-13/features/r03-f65-schema-drift.ts` (367) | `nrj8n_schema_drift_mapper_f65` | 3 |
| F66 | #70 | `packages/core/src/prod-batch-14/features/r03-f66-subworkflow-registry.ts` (265) | `nrj8n_subworkflow_registry_f66` | 3 |
| F67 | #71 | `packages/core/src/prod-batch-14/features/r03-f67-deterministic-scheduler.ts` (269) | `nrj8n_deterministic_scheduler_f67` | 3 |
| F68 | #72 | `packages/core/src/prod-batch-14/features/r03-f68-airgap-k8s-operator.ts` (294) | `nrj8n_airgap_k8s_operator_f68` | 3 |
| F69 | #73 | `packages/core/src/prod-batch-14/features/r03-f69-multi-agent-consensus.ts` (300) | `nrj8n_multi_agent_consensus_f69` | 3 |
| F70 | #74 | `packages/core/src/prod-batch-14/features/r03-f70-tamper-evident-audit.ts` (320) | `nrj8n_tamper_evident_audit_f70` | 3 |
| F71 | #75 | `packages/core/src/prod-batch-15/features/r03-f71-webhook-fuzzer.ts` (261) | `nrj8n_webhook_fuzzer_f71` | 3 |
| F72 | #76 | `packages/core/src/prod-batch-15/features/r03-f72-fair-share-queue.ts` (239) | `nrj8n_fair_share_queue_f72` | 3 |
| F73 | #77 | `packages/core/src/prod-batch-15/features/r03-f73-workflow-runbook.ts` (322) | `nrj8n_workflow_runbook_f73` | 3 |
| F74 | #78 | `packages/core/src/prod-batch-15/features/r03-f74-erp-ledger-sync.ts` (246) | `nrj8n_erp_ledger_sync_f74` | 3 |
| F75 | #79 | `packages/core/src/prod-batch-15/features/r03-f75-edge-webhook-responder.ts` (259) | `nrj8n_edge_webhook_responder_f75` | 3 |
| F76 | #80 | `packages/core/src/prod-batch-16/features/r03-f76-federated-mesh.ts` (200) | `nrj8n_federated_mesh_f76` | 3 |
| F77 | #81 | `packages/core/src/prod-batch-16/features/r03-f77-live-canvas-crdt.ts` (203) | `nrj8n_live_canvas_crdt_f77` | 3 |
| F78 | #82 | `packages/core/src/prod-batch-16/features/r03-f78-topology-advisor.ts` (258) | `nrj8n_topology_advisor_f78` | 3 |
| F79 | #83 | `packages/core/src/prod-batch-16/features/r03-f79-open-weight-ai-strategy.ts` (224) | `nrj8n_open_weight_ai_f79` | 3 |
| F80 | #84 | `packages/core/src/prod-batch-16/features/r03-f80-autonomous-nl-execution.ts` (216) | `nrj8n_autonomous_nl_exec_f80` | 3 |

## Foundation changes and verification

- `5305d32b38b2c1111173299282fdf3410aa17300`: reject ambiguous/spoofed auth, malformed JWT claims, and fail-open test evidence; 7 formerly failing regressions pass.
- `0918f94a4533e6d3e23169c32acb0ae99f259b5f`: initial pinned native regression workflow; 9/9 passed.
- `2804c2a8ca08c4c4f32760f1b6c2167541be5e47`: replace inapplicable 24 upstream-only PR jobs with actual fork-native standalone build/test/lint, Docker smoke, declarations and fail-closed aggregate. Full workflow started rather than failing at startup; logs found a real editor router syntax error.
- `705786fa5f9cf91ded47eb9ba870544c0186a16c`: fix malformed route block, local resilience and atomic PostgreSQL ledger; register shared prefixed migrations, protect the audit chain and add real PostgreSQL test service. Hosted pinned Node rejected the retired transform-only flags, corrected next.
- `d2e64332a72a8a4b445d2691d75ac9163ada95c0`: use native strip-only tests, explicit constructors, fix 47 exact stylelint color issues. [Native and PostgreSQL run 53097565060](https://github.com/kawakaze430/nrj8n/actions/runs/53097565060): 16+4 native tests and 4 real PostgreSQL tests passed, no failed/skipped tests. Real PostgreSQL verified prefixed migration up/down, 50 concurrent appends in two tenants, exact checksum fields, rollback on injected INSERT failure, orphan/fork rejection and audit immutability. [Full PR workflow](https://github.com/kawakaze430/nrj8n/actions/runs/53097565252) reached the real build/format/lint/tests phase; its build succeeded, then observed core format, frontend ESLint and backend ESLint failures. CLA/required review startup failures belong to base-branch upstream app workflows.
- This follow-up addresses the observed lint issues without suppressions, fixes Batch 1 PATCH/current-version contract, adds a real PostgreSQL token bucket and authenticated project-scoped host usage read route, tests and an additional required real PostgreSQL CLI integration gate. 22 native regression tests passed locally against the changed source; hosted verification remains required for this follow-up.
- Local cloud Git remote and npm package registry returned HTTP 403. No full local checkout/build is claimed. Actual Node local is v24.24.0; hosted pinned Node 26.13.1 and pnpm 12.4.2 are authoritative.
- No direct master push, no force push, no merge, no disabled checks, no subagent or delegated work.

## Remaining launch blockers

Full exact-head CI must execute and pass without counting skipped/upstream-unavailable jobs as success. Verify the newly mounted host API and distributed quota behavior against real PostgreSQL, document migration/rollback and actual browser behavior, integrate each feature's own registered DDL, contracts and secure route, coordinate transaction/outbox with state and usage, adopt distributed admission and recovery across all workers, and fulfill the acceptance workload per #1/#2. See #85 for the dependency-ordered roadmap and commercialization/license blocker. Do not promote a branch merely because its native smoke tests pass.


## Foundation implementation checkpoint (2027-01-01)

- `df7a3b749d366a75c0a815579d3720a24cca1f35`: real host project-scoped usage API with native session permissions, prefixed PostgreSQL migrations and append-only ledger, distributed tenant rate limiting. [Native/real PostgreSQL CI](https://github.com/kawakaze430/nrj8n/actions/runs/53098688174) passed 22 native and 5 PostgreSQL tests. [Real host API job](https://github.com/kawakaze430/nrj8n/actions/runs/53098688250/job/164426675609) passed all 3 tests; frontend lint also passed in that run. The full gate had remaining format/backend-lint failures and ongoing test jobs, not a green verdict.
- This follow-up applies the hosted formatter diff, fixes the specific migration lint violation, adds a native authenticated read-only project usage page and tests, and introduces a transactional idempotency/outbox contract (including PostgreSQL migration, rollback refusal, concurrency, conflict and lease tests). Local native regression: 23 passed, zero failed/skipped. Hosted test and gate results for this follow-up remain pending. The outbox is an at-least-once persistence/claim contract; actual provider dispatch is future tracker work, not claimed complete.
- Base-branch-only upstream CLA and required-review startup failures remain outside the PR branch's control. Do not bypass or lower checks; owner must resolve base-branch configuration through the normal protected review process. No feature PR was merged and no direct master push occurred.


## Exact-head CI repair checkpoint: 7a795564

[Full CI run](https://github.com/kawakaze430/nrj8n/actions/runs/53099773674) completed: all five lint jobs, four frontend shards, two CLI unit shards, three CLI integration shards, backend unit/integration, SQLite smoke, frontend declarations and [real PostgreSQL host API](https://github.com/kawakaze430/nrj8n/actions/runs/53099773674/job/164430088839) passed. The last job passed all four tests including the newly introduced transactional idempotency/outbox concurrent replay, rollback and lease contract. [Native + real PostgreSQL](https://github.com/kawakaze430/nrj8n/actions/runs/53099773667) passed 23 + 5 tests without failures or skips. Two actual root failures remain: formatter found seven files requiring normalization, and [nodes unit](https://github.com/kawakaze430/nrj8n/actions/runs/53099773674/job/164430089056) had 18,441 passes, one failure (Google Calendar hardcoded future-year fixture became current-year on January 1, 2027), four expected failures and two skips. This repair applies the exact hosted formatter diff with all hunk context verified, and freezes the clock for the existing Calendar assertion without disabling or weakening it. No product behavior changed by the Calendar test repair. New-head full CI is required before any merge-ready claim. Base-branch-only upstream CLA and Owners Required Reviews startup failures still require owner-reviewed base-branch workflow correction.
