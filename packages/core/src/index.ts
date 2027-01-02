import * as NodeExecuteFunctions from './node-execute-functions';

export * from './binary-data';
export * from './constants';
export { StorageConfig } from './storage.config';
export { FsByteStoreService } from './fs-byte-store.service';
export * from './credentials';
export * from './data-deduplication-service';
export * from './encryption';
export * from './errors';
export * from './execution-engine';
export * from './html-sandbox';
export * from './instance-settings';
export * from './nodes-loader';
export * from './utils';
export * from './webhook-response';
export { WorkflowHasIssuesError } from './errors/workflow-has-issues.error';
export * from './observability';

export type * from './interfaces';
export * from './node-execute-functions';
export { NodeExecuteFunctions };

export { CUSTOM_NODES_PACKAGE_NAME } from './nodes-loader/constants';

// Shared NRJ8N foundation primitives used by host services/controllers.
export {
	createNrj8nQueryExecutor,
	PostgresUsageLedgerRepository,
	PostgresTenantRateLimiter,
	type UsageAuditLedgerEntry,
} from './prod-batch-1/db/postgres-repository';
export { SPOOFABLE_IDENTITY_HEADERS } from './security/nrj8n-auth-guard';

export {
	Nrj8nMutationCoordinator,
	canonicalNrj8nJson,
	Nrj8nIdempotencyConflict,
	PostgresNrj8nOutbox,
	type Nrj8nJson,
} from './prod-batch-1/db/nrj8n-mutation';
export type { SqlQueryExecutor } from './prod-batch-1/db/postgres-repository';

export {
	createDurableDagExecution,
	CreateDurableDagSchema,
	DagConflictError,
	DagValidationError,
	DurableDagWorkflowService,
	type DurableDagPayload,
	type DagExecutionTarget,
} from './prod-batch-1/features/r03-f01-durable-dag';
export { PostgresFeatureStateRepository } from './prod-batch-1/db/postgres-repository';

export * from './prod-batch-1/features/r03-f01-canonical-handoff';
export { ConfiguredCanonicalDagAuthority } from './prod-batch-1/features/r03-f01-configured-authority';

export {
	AgentHandoffService,
	AgentHandoffError,
	CreateAgentHandoffSchema,
	UpdateAgentHandoffSchema,
	createAgentHandoffTransaction,
	decideAgentHandoffTransaction,
	type AgentHandoffPayload,
} from './prod-batch-11/features/r03-f51-agent-handoff';
export { PostgresBatch11FeatureRepository } from './prod-batch-11/db/batch11-postgres-repository';

export {
	ConfiguredAgentHandoffRuntime,
	ProviderSuspendSchema,
	VerifiedHandoffDecisionSchema,
	HANDOFF_PROVIDER_KEY_PREFIX,
	type HandoffRuntimeAccess,
} from './prod-batch-11/features/r03-f51-configured-runtime';
export { VerifiedAgentHandoffService } from './prod-batch-11/features/r03-f51-verified-service';
export {
	handoffRuntimeDigest,
	handoffRuntimeKeyId,
	handoffRuntimeOperationId,
	signHandoffRuntimeProof,
	verifyHandoffRuntimeProof,
	validateSuspendProof,
	validateHandoffRuntimeReceipt,
	type HandoffPrincipal,
	type HandoffRuntimeScope,
	type HandoffRuntimeReceipt,
	type HandoffSuspendProof,
} from './prod-batch-11/features/r03-f51-runtime-protocol';
