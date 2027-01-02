import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	sha256Canonical,
} from '../shared/resilience-and-crypto';
import {
	type AgentSourceSpan,
	type GroundedExtraction,
	heuristicStructuredExtract,
	validateExtractionScope,
	validateGroundedInference,
	validExtractionKey,
} from './r03-f04-grounding';
import {
	agentRequestDigest,
	type AgentEncryptionScope,
	openAgentData,
	sealAgentData,
	type SealedAgentData,
} from './r03-f04-sealed-data';

export type { AgentSourceSpan } from './r03-f04-grounding';
export const R03_F04_FEATURE_ID = 'R03-F04' as const;
export const R03_F04_CLOUD_EVENT_TYPE =
	'com.kestrel.r03.langchain_mcp_agent_orchestration.v1' as const;
export const R03_F04_CLOUD_EVENT_SOURCE = '/kestrel/r03/f04/langchain-mcp' as const;
export const AGENT_RUN_TOPIC = 'nrj8n.agent.run';

export const ModelRouteSchema = z.enum(['r38-primary', 'byok', 'local-heuristic']);
export type ModelRoute = z.infer<typeof ModelRouteSchema>;

export const AgentRunStatusSchema = z.enum(['queued', 'completed', 'cancelled', 'failed']);
export type AgentRunStatus = z.infer<typeof AgentRunStatusSchema>;
const ToolNameSchema = z
	.string()
	.min(1)
	.max(128)
	.regex(/^[A-Za-z0-9_.:-]+$/);
export const ToolTraceEntrySchema = z
	.object({
		tool: ToolNameSchema,
		allowed: z.literal(true),
		durationMs: z.number().int().min(0).max(120_000),
		outcome: z.enum(['completed', 'failed']),
	})
	.strict();
export type ToolTraceEntry = z.infer<typeof ToolTraceEntrySchema>;

export const CreateAgentRunSchema = z
	.object({
		agentName: z.string().trim().min(1).max(255),
		prompt: z.string().min(1).max(16_000),
		allowedTools: z.array(ToolNameSchema).max(25).default([]),
		maxIterations: z.number().int().min(1).max(25).default(5),
		outputSchemaKeys: z.array(z.string().refine(validExtractionKey)).max(50).default([]),
		modelRoute: ModelRouteSchema.default('r38-primary'),
	})
	.strict();

export const UpdateAgentRunSchema = z
	.object({
		version: z.number().int().positive(),
		status: z.literal('cancelled'),
	})
	.strict();

type CreateInput = z.infer<typeof CreateAgentRunSchema>;
type UpdateInput = z.infer<typeof UpdateAgentRunSchema>;

export interface AgentCloudEventData {
	readonly agentName: string;
	readonly promptDigest: string;
	readonly modelRoute: ModelRoute;
	readonly status: AgentRunStatus;
	readonly confidenceScore: number;
	readonly extractedKeys: readonly string[];
	readonly toolInvocationCount: number;
	readonly degradedFallbackUsed: boolean;
	readonly actorId: string;
}

export interface AgentOrchestrationPayload {
	readonly agentName: string;
	readonly createdBy: string;
	readonly requestDigest: string;
	readonly promptDigest: string;
	readonly encryptedPrompt: SealedAgentData;
	readonly allowedTools: readonly string[];
	readonly outputSchemaKeys: readonly string[];
	readonly maxIterations: number;
	readonly modelRoute: ModelRoute;
	readonly effectiveModelRoute?: ModelRoute;
	readonly encryptedResult?: SealedAgentData;
	readonly confidenceScore: number;
	readonly providerConfidence?: number;
	readonly sourceSpans: readonly AgentSourceSpan[];
	readonly toolTrace: readonly ToolTraceEntry[];
	readonly cloudEvent: CloudEventEnvelope<AgentCloudEventData>;
	readonly degradedFallbackUsed: boolean;
	readonly failureCode?: 'POLICY_DENIED' | 'ITERATION_LIMIT' | 'INVALID_RUN';
}

export interface AgentPrincipal {
	readonly tenantId: string;
	readonly actorId: string;
}

export type AgentRunAuthorizer = (
	principal: AgentPrincipal,
	route: ModelRoute,
	tools: readonly string[],
) => Promise<boolean>;

export interface AgentObservation {
	readonly tool: string;
	readonly output: Nrj8nJson;
}

export type R38InferenceFn = (input: {
	principal: AgentPrincipal;
	route: Exclude<ModelRoute, 'local-heuristic'>;
	prompt: string;
	keys: readonly string[];
	allowedTools: readonly string[];
	observations: readonly AgentObservation[];
	operationId: string;
	signal: AbortSignal;
}) => Promise<unknown>;

/** Adapter must enforce the tenant's current read-only registry and use operationId
 * for provider deduplication. Mutating/unknown MCP tools are not supported. */
export interface McpReadOnlyToolAdapter {
	authorize(principal: AgentPrincipal, tool: string): Promise<boolean>;
	invoke(input: {
		principal: AgentPrincipal;
		tool: string;
		args: Nrj8nJson;
		operationId: string;
		signal: AbortSignal;
	}): Promise<unknown>;
}

export interface LangChainMcpServiceDependencies {
	readonly repo: PostgresFeatureStateRepository<AgentOrchestrationPayload>;
	readonly ledger: PostgresUsageLedgerRepository;
	readonly encryptionKey: string;
}

export interface CreateAgentRunResult {
	readonly record: FeatureStateRow<AgentOrchestrationPayload>;
	readonly deduplicated: boolean;
	readonly degradedFallbackUsed: boolean;
}

export class AgentRunError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AgentRunError';
	}
}

export class DisallowedToolError extends AgentRunError {
	constructor(readonly tool: string) {
		super(403, 'DISALLOWED_TOOL', 'Tool is not authorized for this run.');
	}
}

export class AgentRunNotFoundError extends AgentRunError {
	constructor() {
		super(404, 'AGENT_RUN_NOT_FOUND', 'Agent run not found.');
	}
}

function validateScope(principal: AgentPrincipal, key: string) {
	for (const value of [principal.tenantId, principal.actorId, key]) {
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			value.includes('\0') ||
			Buffer.byteLength(value, 'utf8') > 255
		) {
			throw new AgentRunError(400, 'INVALID_SCOPE', 'Invalid authenticated agent scope.');
		}
	}
}

function normalize(raw: CreateInput) {
	const input = CreateAgentRunSchema.parse(raw);
	validateExtractionScope(input.prompt, input.outputSchemaKeys);
	if (input.modelRoute === 'local-heuristic' && input.allowedTools.length > 0) {
		throw new AgentRunError(
			400,
			'LOCAL_TOOLS_UNSUPPORTED',
			'Local deterministic extraction does not execute MCP tools.',
		);
	}
	return {
		...input,
		allowedTools: [...new Set(input.allowedTools)].sort(),
		outputSchemaKeys: [...input.outputSchemaKeys].sort(),
	};
}

/** All reads and transitions verify the original durable evidence. */
export function assertAgentRunIntegrity(row: FeatureStateRow<AgentOrchestrationPayload>) {
	const expected =
		row.status === 'queued'
			? sha256Canonical({
					tenantId: row.tenantId,
					idempotencyKey: row.idempotencyKey,
					status: 'queued',
					payload: row.payload,
				})
			: sha256Canonical({
					id: row.id,
					status: row.status,
					version: row.version,
					payload: row.payload,
				});
	if (
		!AgentRunStatusSchema.safeParse(row.status).success ||
		row.auditChecksum !== expected ||
		(row.status === 'queued' ? row.version !== 1 : row.version !== 2)
	) {
		throw new AgentRunError(409, 'AGENT_STATE_INTEGRITY', 'Agent run evidence changed.');
	}
}

function scopeFor(row: FeatureStateRow<AgentOrchestrationPayload>): AgentEncryptionScope {
	return {
		tenantId: row.tenantId,
		actorId: row.payload.createdBy,
		idempotencyKey: row.idempotencyKey,
	};
}

function eventFor(
	tenantId: string,
	subject: string,
	payload: Omit<AgentOrchestrationPayload, 'cloudEvent'>,
	status: AgentRunStatus,
) {
	return buildCloudEventEnvelope<AgentCloudEventData>({
		type: R03_F04_CLOUD_EVENT_TYPE,
		source: R03_F04_CLOUD_EVENT_SOURCE,
		tenantId,
		subject,
		data: {
			agentName: payload.agentName,
			promptDigest: payload.promptDigest,
			modelRoute: payload.effectiveModelRoute ?? payload.modelRoute,
			status,
			confidenceScore: payload.confidenceScore,
			extractedKeys: payload.sourceSpans.map((span) => span.key),
			toolInvocationCount: payload.toolTrace.length,
			degradedFallbackUsed: payload.degradedFallbackUsed,
			actorId: payload.createdBy,
		},
	});
}

export class LangChainMcpService {
	private readonly repo: PostgresFeatureStateRepository<AgentOrchestrationPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly encryptionKey: string;

	constructor(deps: LangChainMcpServiceDependencies) {
		this.repo = deps.repo;
		this.ledger = deps.ledger;
		this.encryptionKey = deps.encryptionKey;
	}

	/** Reserve durable work; model and MCP operations never run in the create transaction. */
	async create(
		principal: AgentPrincipal,
		idempotencyKey: string,
		raw: CreateInput,
	): Promise<CreateAgentRunResult> {
		validateScope(principal, idempotencyKey);
		const startedAt = Date.now();
		const input = normalize(raw);
		const scope = { ...principal, idempotencyKey };
		const requestDigest = agentRequestDigest(
			this.encryptionKey,
			canonicalNrj8nJson({ actorId: principal.actorId, ...input }),
		);
		const replay = (record: FeatureStateRow<AgentOrchestrationPayload>): CreateAgentRunResult => {
			if (
				record.payload.createdBy !== principal.actorId ||
				record.payload.requestDigest !== requestDigest
			) {
				throw new AgentRunError(
					409,
					'IDEMPOTENCY_PAYLOAD_CONFLICT',
					'Agent run key belongs to another request.',
				);
			}
			assertAgentRunIntegrity(record);
			return {
				record,
				deduplicated: true,
				degradedFallbackUsed: record.payload.degradedFallbackUsed,
			};
		};
		const prior = await this.repo.findByIdempotencyKey(principal.tenantId, idempotencyKey);
		if (prior) return replay(prior);
		const data: Omit<AgentOrchestrationPayload, 'cloudEvent'> = {
			agentName: input.agentName,
			createdBy: principal.actorId,
			requestDigest,
			promptDigest: agentRequestDigest(this.encryptionKey, input.prompt),
			encryptedPrompt: sealAgentData(this.encryptionKey, scope, 'prompt', input.prompt),
			allowedTools: input.allowedTools,
			outputSchemaKeys: input.outputSchemaKeys,
			maxIterations: input.maxIterations,
			modelRoute: input.modelRoute,
			confidenceScore: 0,
			sourceSpans: [],
			toolTrace: [],
			degradedFallbackUsed: false,
		};
		const payload: AgentOrchestrationPayload = {
			...data,
			cloudEvent: eventFor(principal.tenantId, idempotencyKey, data, 'queued'),
		};
		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: 'queued',
			payload,
			auditChecksum: sha256Canonical({
				tenantId: principal.tenantId,
				idempotencyKey,
				status: 'queued',
				payload,
			}),
		});
		if (deduplicated) return replay(record);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: R03_F04_FEATURE_ID,
			entityId: record.id,
			action: 'queue',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});
		return { record, deduplicated: false, degradedFallbackUsed: false };
	}

	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}

	async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	/** Clients cannot fabricate tool traces, completion or extracted data. */
	async update(principal: AgentPrincipal, id: string, raw: UpdateInput) {
		const parsed = UpdateAgentRunSchema.parse(raw);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing || existing.payload.createdBy !== principal.actorId)
			throw new AgentRunNotFoundError();
		assertAgentRunIntegrity(existing);
		if (existing.status !== 'queued')
			throw new AgentRunError(409, 'AGENT_RUN_TERMINAL', 'Agent run is terminal.');
		const payload = {
			...existing.payload,
			cloudEvent: eventFor(principal.tenantId, id, existing.payload, 'cancelled'),
		};
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: parsed.version,
			status: 'cancelled',
			payload,
			auditChecksum: sha256Canonical({
				id,
				status: 'cancelled',
				version: parsed.version + 1,
				payload,
			}),
		});
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: R03_F04_FEATURE_ID,
			entityId: id,
			action: 'cancel',
			latencyMs: 0,
		});
		return updated;
	}

	async remove(principal: AgentPrincipal, id: string): Promise<boolean> {
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing || existing.payload.createdBy !== principal.actorId) return false;
		throw new AgentRunError(409, 'AGENT_RUN_IMMUTABLE', 'Agent run history cannot be deleted.');
	}
}

export async function createAgentRunTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: AgentPrincipal,
	key: string,
	raw: CreateInput,
	encryptionKey: string,
	authorize: AgentRunAuthorizer,
) {
	validateScope(principal, key);
	const input = normalize(raw);
	// Authorization is checked even when coordinator returns a cached result.
	if (!Object.is(await authorize(principal, input.modelRoute, input.allowedTools), true)) {
		throw new AgentRunError(
			403,
			'AGENT_RUN_FORBIDDEN',
			'Model route or requested tools are forbidden.',
		);
	}
	const requestDigest = agentRequestDigest(
		encryptionKey,
		canonicalNrj8nJson({ actorId: principal.actorId, ...input }),
	);
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.agent.create',
			idempotencyKey: key,
			request: { requestDigest },
		},
		async (db) => {
			if (!Object.is(await authorize(principal, input.modelRoute, input.allowedTools), true))
				throw new AgentRunError(
					403,
					'AGENT_RUN_FORBIDDEN',
					'Model route or requested tools are forbidden.',
				);
			const service = new LangChainMcpService({
				repo: new PostgresFeatureStateRepository<AgentOrchestrationPayload>(
					db,
					'nrj8n_core_f04_state_f04',
				),
				ledger: new PostgresUsageLedgerRepository(db),
				encryptionKey,
			});
			const created = await service.create(principal, key, input);
			if (!created.deduplicated)
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: principal.tenantId,
					eventKey: `agent:${created.record.id}`,
					topic: AGENT_RUN_TOPIC,
					payload: { runId: created.record.id },
				});
			return {
				runId: created.record.id,
				status: created.record.status,
				version: created.record.version,
			};
		},
	);
}

/** Select only the authenticated creator's rows, before pagination. */
export async function listOwnAgentRuns(
	db: SqlQueryExecutor,
	p: AgentPrincipal,
	limit = 50,
	offset = 0,
) {
	if (
		!Number.isSafeInteger(limit) ||
		limit < 1 ||
		limit > 100 ||
		!Number.isSafeInteger(offset) ||
		offset < 0 ||
		offset > 1000000
	)
		throw new AgentRunError(400, 'INVALID_PAGE', 'Invalid agent run page.');
	const table = qualifyNrj8nTable(db, 'nrj8n_core_f04_state_f04');
	const ids = await db.query<{ id: string }>(
		`SELECT id FROM ${table} WHERE tenant_id=$1 AND payload_json->>'createdBy'=$2 ORDER BY updated_at DESC,id LIMIT $3 OFFSET $4`,
		[p.tenantId, p.actorId, limit, offset],
	);
	const repo = new PostgresFeatureStateRepository<AgentOrchestrationPayload>(
		db,
		'nrj8n_core_f04_state_f04',
	);
	const rows = [];
	for (const { id } of ids.rows) {
		const row = await repo.findById(p.tenantId, id);
		if (!row || row.payload.createdBy !== p.actorId) throw new AgentRunNotFoundError();
		assertAgentRunIntegrity(row);
		rows.push(row);
	}
	return rows;
}

export async function cancelAgentRunTransaction(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: AgentPrincipal,
	id: string,
	key: string,
	raw: UpdateInput,
	encryptionKey: string,
	authorize: AgentRunAuthorizer,
) {
	validateScope(principal, key);
	const input = UpdateAgentRunSchema.parse(raw);
	const current = await new PostgresFeatureStateRepository<AgentOrchestrationPayload>(
		db,
		'nrj8n_core_f04_state_f04',
	).findById(principal.tenantId, id);
	if (
		!current ||
		current.payload.createdBy !== principal.actorId ||
		!(await authorize(principal, current.payload.modelRoute, current.payload.allowedTools))
	)
		throw new AgentRunNotFoundError();
	assertAgentRunIntegrity(current);
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.agent.cancel',
			idempotencyKey: key,
			request: { id, version: input.version, status: input.status },
		},
		async (db) => {
			const repo = new PostgresFeatureStateRepository<AgentOrchestrationPayload>(
				db,
				'nrj8n_core_f04_state_f04',
			);
			const row = await repo.findById(principal.tenantId, id);
			if (
				!row ||
				row.payload.createdBy !== principal.actorId ||
				!(await authorize(principal, row.payload.modelRoute, row.payload.allowedTools))
			)
				throw new AgentRunNotFoundError();
			const service = new LangChainMcpService({
				repo,
				ledger: new PostgresUsageLedgerRepository(db),
				encryptionKey,
			});
			const cancelled = await service.update(principal, id, input);
			return { runId: cancelled.id, status: cancelled.status, version: cancelled.version };
		},
	);
}

function boundedJson(raw: unknown): Nrj8nJson {
	const text = canonicalNrj8nJson(raw);
	if (Buffer.byteLength(text, 'utf8') > 16 * 1024) throw new Error('MCP payload exceeds 16 KiB.');
	return JSON.parse(text) as Nrj8nJson;
}

const StepSchema = z.discriminatedUnion('kind', [
	z
		.object({
			kind: z.literal('result'),
			fields: z.record(z.string(), z.unknown()),
			confidence: z.number(),
		})
		.strict(),
	z.object({ kind: z.literal('tool'), tool: ToolNameSchema, args: z.unknown() }).strict(),
]);

type ExecutionOutcome =
	| {
			status: 'completed';
			extraction: GroundedExtraction;
			effectiveModelRoute: ModelRoute;
			degradedFallbackUsed: boolean;
			toolTrace: readonly ToolTraceEntry[];
	  }
	| {
			status: 'failed';
			failureCode: 'POLICY_DENIED' | 'ITERATION_LIMIT' | 'INVALID_RUN';
			toolTrace: readonly ToolTraceEntry[];
	  };

async function boundedCall<T>(
	deadlineMs: number,
	work: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
	const controller = new AbortController();
	const remaining = deadlineMs - Date.now();
	if (remaining <= 0) throw new Error('Agent execution deadline exceeded.');
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			work(controller.signal),
			new Promise<T>((_resolve, reject) => {
				timer = setTimeout(() => {
					controller.abort();
					reject(new Error('Agent execution deadline exceeded.'));
				}, remaining);
			}),
		]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

/** Real injected inference and read-only tool execution; all returned fields
 * must be grounded in the submitted prompt. External tool output is transient,
 * not accepted as a source span or stored in the job history. */
export async function executeGroundedAgentRun(
	row: FeatureStateRow<AgentOrchestrationPayload>,
	encryptionKey: string,
	authorize: AgentRunAuthorizer,
	inference?: R38InferenceFn,
	tools?: McpReadOnlyToolAdapter,
): Promise<ExecutionOutcome> {
	const payload = row.payload;
	const principal = { tenantId: row.tenantId, actorId: payload.createdBy };
	const trace: ToolTraceEntry[] = [];
	let prompt: string;
	try {
		assertAgentRunIntegrity(row);
		prompt = openAgentData(encryptionKey, scopeFor(row), 'prompt', payload.encryptedPrompt);
		const input = normalize({
			agentName: payload.agentName,
			prompt,
			allowedTools: [...payload.allowedTools],
			outputSchemaKeys: [...payload.outputSchemaKeys],
			maxIterations: payload.maxIterations,
			modelRoute: payload.modelRoute,
		});
		if (
			agentRequestDigest(
				encryptionKey,
				canonicalNrj8nJson({ actorId: principal.actorId, ...input }),
			) !== payload.requestDigest
		) {
			throw new Error('Agent request digest mismatch.');
		}
	} catch {
		return { status: 'failed', failureCode: 'INVALID_RUN', toolTrace: trace };
	}
	const fallback = (): ExecutionOutcome => ({
		status: 'completed',
		extraction: heuristicStructuredExtract(prompt, payload.outputSchemaKeys),
		effectiveModelRoute: 'local-heuristic',
		degradedFallbackUsed: payload.modelRoute !== 'local-heuristic',
		toolTrace: trace,
	});

	// One total bound, not a new timeout budget for each step.
	const deadline = Date.now() + 10_000;
	try {
		if (
			!(await boundedCall(
				deadline,
				async () => await authorize(principal, payload.modelRoute, payload.allowedTools),
			))
		) {
			return { status: 'failed', failureCode: 'POLICY_DENIED', toolTrace: trace };
		}
	} catch {
		return { status: 'failed', failureCode: 'POLICY_DENIED', toolTrace: trace };
	}
	if (payload.modelRoute === 'local-heuristic' || !inference) return fallback();
	const route = payload.modelRoute;
	const observations: AgentObservation[] = [];
	for (let step = 0; step < payload.maxIterations; step += 1) {
		const operationId = `agent:${row.id}:step:${step}`;
		if (step > 0) {
			try {
				if (
					!(await boundedCall(
						deadline,
						async () => await authorize(principal, route, payload.allowedTools),
					))
				) {
					return { status: 'failed', failureCode: 'POLICY_DENIED', toolTrace: trace };
				}
			} catch {
				return { status: 'failed', failureCode: 'POLICY_DENIED', toolTrace: trace };
			}
		}
		let reply: z.infer<typeof StepSchema>;
		try {
			reply = StepSchema.parse(
				await boundedCall(
					deadline,
					async (signal) =>
						await inference({
							principal,
							route,
							prompt,
							keys: payload.outputSchemaKeys,
							allowedTools: payload.allowedTools,
							observations,
							operationId,
							signal,
						}),
				),
			);
		} catch {
			return fallback();
		}
		if (reply.kind === 'result') {
			try {
				const extraction = validateGroundedInference(prompt, payload.outputSchemaKeys, {
					fields: reply.fields,
					confidence: reply.confidence,
				});
				return {
					status: 'completed',
					extraction,
					effectiveModelRoute: route,
					degradedFallbackUsed: false,
					toolTrace: trace,
				};
			} catch {
				return fallback();
			}
		}
		const tool = reply.tool;
		if (!payload.allowedTools.includes(tool) || !tools) {
			return { status: 'failed', failureCode: 'POLICY_DENIED', toolTrace: trace };
		}
		if (step + 1 >= payload.maxIterations)
			return { status: 'failed', failureCode: 'ITERATION_LIMIT', toolTrace: trace };
		try {
			if (!(await boundedCall(deadline, async () => await tools.authorize(principal, tool)))) {
				return { status: 'failed', failureCode: 'POLICY_DENIED', toolTrace: trace };
			}
			const args = boundedJson(reply.args);
			const started = Date.now();
			try {
				const output = boundedJson(
					await boundedCall(
						deadline,
						async (signal) => await tools.invoke({ principal, tool, args, operationId, signal }),
					),
				);
				trace.push({
					tool,
					allowed: true,
					durationMs: Math.min(120_000, Math.max(0, Date.now() - started)),
					outcome: 'completed',
				});
				observations.push({ tool, output });
			} catch {
				trace.push({
					tool,
					allowed: true,
					durationMs: Math.min(120_000, Math.max(0, Date.now() - started)),
					outcome: 'failed',
				});
				return { status: 'failed', failureCode: 'INVALID_RUN', toolTrace: trace };
			}
		} catch {
			return { status: 'failed', failureCode: 'INVALID_RUN', toolTrace: trace };
		}
	}
	return { status: 'failed', failureCode: 'ITERATION_LIMIT', toolTrace: trace };
}

export function readAgentExtraction(
	row: FeatureStateRow<AgentOrchestrationPayload>,
	principal: AgentPrincipal,
	encryptionKey: string,
): GroundedExtraction | null {
	if (row.tenantId !== principal.tenantId || row.payload.createdBy !== principal.actorId)
		throw new AgentRunNotFoundError();
	assertAgentRunIntegrity(row);
	if (row.status !== 'completed' || !row.payload.encryptedResult) return null;
	const raw: unknown = JSON.parse(
		openAgentData(encryptionKey, scopeFor(row), 'result', row.payload.encryptedResult),
	);
	const prompt = openAgentData(encryptionKey, scopeFor(row), 'prompt', row.payload.encryptedPrompt);
	// Revalidate encrypted persisted evidence on read, not raw provider confidence claims.
	if (!raw || typeof raw !== 'object' || Array.isArray(raw) || !('fields' in raw))
		throw new Error('Invalid sealed extraction result.');
	const fields = raw as { fields: Record<string, string> };
	const validated = validateGroundedInference(prompt, row.payload.outputSchemaKeys, {
		fields: fields.fields,
		confidence: row.payload.providerConfidence ?? 0,
	});
	return {
		fields: validated.fields,
		spans: validated.spans,
		confidence: validated.confidence,
		...(row.payload.providerConfidence === undefined
			? {}
			: { providerConfidence: row.payload.providerConfidence }),
	};
}

export async function finalizeAgentLease(
	coordinator: Nrj8nMutationCoordinator,
	worker: AgentPrincipal,
	lease: { id: string; leaseId: string; runId: string },
	outcome: ExecutionOutcome,
	encryptionKey: string,
) {
	const key = sha256Canonical({ id: lease.id, leaseId: lease.leaseId });
	// No prompt, result, tool observations or arguments in the shared idempotency results.
	const digest = agentRequestDigest(encryptionKey, canonicalNrj8nJson(outcome));
	return await coordinator.execute(
		{
			...worker,
			operation: 'nrj8n.agent.finalize',
			idempotencyKey: key,
			request: { ...lease, digest },
		},
		async (db) => {
			const table = qualifyNrj8nTable(db, 'nrj8n_mutation_outbox');
			const active = await db.query(
				`SELECT id FROM ${table} WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4
			AND payload_json->>'runId'=$5 AND delivered_at IS NULL AND lease_until>clock_timestamp() FOR UPDATE`,
				[worker.tenantId, lease.id, lease.leaseId, AGENT_RUN_TOPIC, lease.runId],
			);
			if (active.rowCount !== 1)
				throw new AgentRunError(409, 'AGENT_LEASE_LOST', 'Agent run lease expired.');
			const stateTable = qualifyNrj8nTable(db, 'nrj8n_core_f04_state_f04');
			await db.query(`SELECT id FROM ${stateTable} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, [
				worker.tenantId,
				lease.runId,
			]);
			const repo = new PostgresFeatureStateRepository<AgentOrchestrationPayload>(
				db,
				'nrj8n_core_f04_state_f04',
			);
			const row = await repo.findById(worker.tenantId, lease.runId);
			if (!row) throw new AgentRunNotFoundError();
			assertAgentRunIntegrity(row);
			const outbox = new PostgresNrj8nOutbox(db);
			if (!(await outbox.complete(worker.tenantId, lease.id, lease.leaseId))) {
				throw new AgentRunError(409, 'AGENT_LEASE_LOST', 'Agent run lease expired.');
			}
			if (row.status === 'cancelled')
				return { runId: row.id, status: row.status, version: row.version };
			if (row.status !== 'queued')
				throw new AgentRunError(409, 'AGENT_RUN_TERMINAL', 'Agent run is terminal.');
			if (
				outcome.toolTrace.length > row.payload.maxIterations ||
				outcome.toolTrace.some(
					(entry) =>
						!row.payload.allowedTools.includes(entry.tool) ||
						!ToolTraceEntrySchema.safeParse(entry).success,
				)
			) {
				throw new AgentRunError(409, 'INVALID_TOOL_TRACE', 'Run trace exceeded authorized bounds.');
			}
			let data: Omit<AgentOrchestrationPayload, 'cloudEvent'>;
			if (outcome.status === 'completed') {
				const prompt = openAgentData(
					encryptionKey,
					scopeFor(row),
					'prompt',
					row.payload.encryptedPrompt,
				);
				const validated = validateGroundedInference(prompt, row.payload.outputSchemaKeys, {
					fields: outcome.extraction.fields,
					confidence: outcome.extraction.providerConfidence ?? 0,
				});
				if (
					(outcome.effectiveModelRoute !== row.payload.modelRoute &&
						outcome.effectiveModelRoute !== 'local-heuristic') ||
					outcome.degradedFallbackUsed !==
						(row.payload.modelRoute !== 'local-heuristic' &&
							outcome.effectiveModelRoute === 'local-heuristic')
				) {
					throw new AgentRunError(
						409,
						'INVALID_RESULT_ROUTE',
						'Run result does not match its authorized route.',
					);
				}
				data = {
					...row.payload,
					effectiveModelRoute: outcome.effectiveModelRoute,
					encryptedResult: sealAgentData(
						encryptionKey,
						scopeFor(row),
						'result',
						canonicalNrj8nJson({
							fields: validated.fields,
							confidence: validated.confidence,
						}),
					),
					confidenceScore: validated.confidence,
					sourceSpans: validated.spans,
					toolTrace: outcome.toolTrace,
					...(outcome.extraction.providerConfidence === undefined
						? {}
						: { providerConfidence: outcome.extraction.providerConfidence }),
					degradedFallbackUsed: outcome.degradedFallbackUsed,
				};
			} else {
				data = { ...row.payload, failureCode: outcome.failureCode, toolTrace: outcome.toolTrace };
			}
			const payload: AgentOrchestrationPayload = {
				...data,
				cloudEvent: eventFor(row.tenantId, row.id, data, outcome.status),
			};
			const updated = await repo.updateWithOptimisticLock({
				tenantId: row.tenantId,
				id: row.id,
				expectedVersion: row.version,
				status: outcome.status,
				payload,
				auditChecksum: sha256Canonical({
					id: row.id,
					status: outcome.status,
					version: row.version + 1,
					payload,
				}),
			});
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: row.tenantId,
				actorId: worker.actorId,
				featureId: R03_F04_FEATURE_ID,
				entityId: row.id,
				action: outcome.status,
				latencyMs: 0,
			});
			return { runId: updated.id, status: updated.status, version: updated.version };
		},
	);
}

/** Single-run leased worker adapter. External inference may be retried after
 * process/lease loss. Provider operation IDs are stable, and tools must be read-only. */
export async function dispatchAgentRunBatch(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	worker: AgentPrincipal,
	encryptionKey: string,
	authorize: AgentRunAuthorizer,
	inference?: R38InferenceFn,
	tools?: McpReadOnlyToolAdapter,
) {
	const claims = await new PostgresNrj8nOutbox(db).claim(worker.tenantId, 1, 60, AGENT_RUN_TOPIC);
	const repo = new PostgresFeatureStateRepository<AgentOrchestrationPayload>(
		db,
		'nrj8n_core_f04_state_f04',
	);
	const results = [];
	for (const claim of claims) {
		const data = claim.payload;
		if (
			!data ||
			typeof data !== 'object' ||
			Array.isArray(data) ||
			typeof data.runId !== 'string' ||
			claim.tenantId !== worker.tenantId ||
			claim.topic !== AGENT_RUN_TOPIC ||
			claim.eventKey !== 'agent:' + data.runId
		) {
			throw new AgentRunError(409, 'INVALID_AGENT_INTENT', 'Invalid agent run identity.');
		}
		const row = await repo.findById(worker.tenantId, data.runId);
		if (!row) throw new AgentRunNotFoundError();
		if (!['queued', 'cancelled'].includes(row.status))
			throw new AgentRunError(409, 'AGENT_RUN_TERMINAL', 'Agent run is terminal.');
		assertAgentRunIntegrity(row);
		let outcome: ExecutionOutcome =
			row.status === 'cancelled'
				? { status: 'failed', failureCode: 'INVALID_RUN', toolTrace: [] }
				: await executeGroundedAgentRun(row, encryptionKey, authorize, inference, tools);
		if (
			row.status !== 'cancelled' &&
			!Object.is(
				await authorize(
					{ tenantId: row.tenantId, actorId: row.payload.createdBy },
					row.payload.modelRoute,
					row.payload.allowedTools,
				),
				true,
			)
		) {
			outcome = { status: 'failed', failureCode: 'POLICY_DENIED', toolTrace: outcome.toolTrace };
		}
		results.push(
			await finalizeAgentLease(
				coordinator,
				worker,
				{ id: claim.id, leaseId: claim.leaseId, runId: row.id },
				outcome,
				encryptionKey,
			),
		);
	}
	return results;
}
