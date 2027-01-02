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
	ALLOWED_CDC_SOURCES,
	CdcIngestorError,
	CdcIngestorService,
	CreateCdcBatchSchema,
	TrustedCdcPageSchema,
	UpdateCdcBatchSchema,
	captureCdcBatchTransaction,
	readCdcStreamCursor,
	setCdcStreamPauseTransaction,
	dispatchCdcIndex,
	type CdcIngestorPayload,
	type CdcAuthority,
	type CdcPrincipal,
	type CdcSourceType,
	type CdcSourceLoader,
	type CdcContentLoader,
	type CdcDlpAdapter,
	type CdcIndexAdapter,
} from './prod-batch-11/features/r03-f52-cdc-ingestor';
export {
	cdcTextDigest,
	validateCdcCursorPair,
} from './prod-batch-11/features/r03-f52-cdc-integrity';
export { PostgresBatch11FeatureRepository } from './prod-batch-11/db/batch11-postgres-repository';

export {
	ConfiguredCdcGateway,
	cdcWireDigest,
} from './prod-batch-11/features/r03-f52-configured-gateway';
