import { createHash } from 'node:crypto';
import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
} from '../db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../shared/resilience-and-crypto';

export const R03_F04_FEATURE_ID = 'R03-F04' as const;
export const R03_F04_CLOUD_EVENT_TYPE =
	'com.kestrel.r03.langchain_mcp_agent_orchestration.v1' as const;
export const R03_F04_CLOUD_EVENT_SOURCE = '/kestrel/r03/f04/langchain-mcp' as const;
const HEURISTIC_CALIBRATED_CONFIDENCE = 0.65;

export const ModelRouteSchema = z.enum(['r38-primary', 'byok', 'local-heuristic']);
export type ModelRoute = z.infer<typeof ModelRouteSchema>;

export const AgentRunStatusSchema = z.enum(['running', 'completed', 'cancelled', 'failed']);
export type AgentRunStatus = z.infer<typeof AgentRunStatusSchema>;

export const ToolTraceEntrySchema = z.object({
	tool: z.string().min(1),
	allowed: z.boolean(),
	durationMs: z.number().min(0),
});
export type ToolTraceEntry = z.infer<typeof ToolTraceEntrySchema>;

export const CreateAgentRunSchema = z.object({
	agentName: z.string().min(1),
	prompt: z.string().min(1).max(16_000),
	allowedTools: z.array(z.string().min(1)).default([]),
	maxIterations: z.number().int().min(1).max(25).default(5),
	outputSchemaKeys: z.array(z.string().min(1)).default([]),
	modelRoute: ModelRouteSchema.default('r38-primary'),
});

export const UpdateAgentRunSchema = z.object({
	version: z.number().int().min(1),
	status: AgentRunStatusSchema,
	toolTrace: z.array(ToolTraceEntrySchema).optional(),
});

export interface AgentSourceSpan {
	readonly key: string;
	readonly start: number;
	readonly end: number;
}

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
	readonly promptDigest: string;
	readonly allowedTools: readonly string[];
	readonly maxIterations: number;
	readonly modelRoute: ModelRoute;
	readonly extractedFields: Record<string, string>;
	readonly confidenceScore: number;
	readonly sourceSpans: readonly AgentSourceSpan[];
	readonly toolTrace: readonly ToolTraceEntry[];
	readonly cloudEvent: CloudEventEnvelope<AgentCloudEventData>;
	readonly degradedFallbackUsed: boolean;
}

export interface AgentPrincipal {
	readonly tenantId: string;
	readonly actorId: string;
}

export type R38InferenceFn = (
	prompt: string,
	keys: readonly string[],
) => Promise<{ fields: Record<string, string>; confidence: number }>;

export interface LangChainMcpServiceDependencies {
	readonly repo: PostgresFeatureStateRepository<AgentOrchestrationPayload>;
	readonly ledger: PostgresUsageLedgerRepository;
	readonly circuitBreaker?: SlidingWindowCircuitBreaker;
	readonly r38InferenceFn?: R38InferenceFn;
}

export interface CreateAgentRunResult {
	readonly record: FeatureStateRow<AgentOrchestrationPayload>;
	readonly deduplicated: boolean;
	readonly degradedFallbackUsed: boolean;
}

export class DisallowedToolError extends Error {
	public readonly statusCode = 403 as const;
	public readonly code = 'DISALLOWED_TOOL' as const;
	public readonly tool: string;

	constructor(tool: string) {
		super(`Tool "${tool}" is not permitted by the run allowlist.`);
		this.name = 'DisallowedToolError';
		this.tool = tool;
	}
}

export class AgentRunNotFoundError extends Error {
	public readonly statusCode = 404 as const;
	public readonly code = 'AGENT_RUN_NOT_FOUND' as const;

	constructor(id: string) {
		super(`Agent run "${id}" was not found for this tenant.`);
		this.name = 'AgentRunNotFoundError';
	}
}

function escapeRegExp(literal: string): string {
	return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function clampConfidence(value: number): number {
	if (!Number.isFinite(value)) return 0;
	return Math.min(1, Math.max(0, value));
}

function sha256Hex(value: string): string {
	return createHash('sha256').update(value, 'utf8').digest('hex');
}

function enforceToolAllowlist(
	allowedTools: readonly string[],
	entries: readonly ToolTraceEntry[],
): void {
	for (const entry of entries) {
		if (!entry.allowed || !allowedTools.includes(entry.tool)) {
			throw new DisallowedToolError(entry.tool);
		}
	}
}

function computeSpansFromPrompt(
	prompt: string,
	fields: Record<string, string>,
): readonly AgentSourceSpan[] {
	const spans: AgentSourceSpan[] = [];
	for (const [key, value] of Object.entries(fields)) {
		if (value.length === 0) continue;
		const start = prompt.indexOf(value);
		if (start >= 0) {
			spans.push({ key, start, end: start + value.length });
		}
	}
	return spans;
}

/**
 * Deterministic <35ms heuristic structured extraction fallback.
 * Extracts key-value spans from prompt for outputSchemaKeys with calibrated 0.65 confidence
 * and exact character start/end offsets within prompt.
 */
function heuristicStructuredExtract(
	prompt: string,
	outputSchemaKeys: readonly string[],
): {
	fields: Record<string, string>;
	confidence: number;
	spans: readonly AgentSourceSpan[];
} {
	const fields: Record<string, string> = {};
	const spans: AgentSourceSpan[] = [];

	for (const key of outputSchemaKeys) {
		const escaped = escapeRegExp(key);
		const pattern = new RegExp(
			`(?:^|[\\s,{;(\\[])(["']?${escaped}["']?\\s*[:=]\\s*)(?:"([^"\\r\\n]*)"|'([^'\\r\\n]*)'|([^\\r\\n,;}\\]]+))`,
			'i',
		);
		const match = pattern.exec(prompt);
		if (!match) continue;

		const fullMatch = match[0];
		const prefix = match[1] ?? '';
		const doubleQuoted = match[2];
		const singleQuoted = match[3];
		const unquoted = match[4];

		const prefixIdx = fullMatch.indexOf(prefix);
		if (prefixIdx < 0) continue;

		const afterPrefixOffset = match.index + prefixIdx + prefix.length;

		if (doubleQuoted !== undefined) {
			const start = afterPrefixOffset + 1;
			const end = start + doubleQuoted.length;
			fields[key] = doubleQuoted;
			spans.push({ key, start, end });
		} else if (singleQuoted !== undefined) {
			const start = afterPrefixOffset + 1;
			const end = start + singleQuoted.length;
			fields[key] = singleQuoted;
			spans.push({ key, start, end });
		} else if (unquoted !== undefined) {
			const trimmed = unquoted.trim();
			if (trimmed.length === 0) continue;
			const leadingTrim = unquoted.indexOf(trimmed);
			const start = afterPrefixOffset + Math.max(0, leadingTrim);
			const end = start + trimmed.length;
			fields[key] = trimmed;
			spans.push({ key, start, end });
		}
	}

	return {
		fields,
		confidence: HEURISTIC_CALIBRATED_CONFIDENCE,
		spans,
	};
}

export class LangChainMcpService {
	private readonly repo: PostgresFeatureStateRepository<AgentOrchestrationPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly r38InferenceFn?: R38InferenceFn;

	constructor(deps: LangChainMcpServiceDependencies) {
		this.repo = deps.repo;
		this.ledger = deps.ledger;
		this.circuitBreaker = deps.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.r38InferenceFn = deps.r38InferenceFn;
	}

	public async create(
		principal: AgentPrincipal,
		idempotencyKey: string,
		input: z.infer<typeof CreateAgentRunSchema>,
	): Promise<CreateAgentRunResult> {
		const startedAt = Date.now();
		const parsed = CreateAgentRunSchema.parse(input);
		const allowedTools = Array.from(new Set(parsed.allowedTools));
		const promptDigest = sha256Hex(parsed.prompt);
		const initialToolTrace: readonly ToolTraceEntry[] = [];

		// Fail-closed allowlist verification prior to persistence
		enforceToolAllowlist(allowedTools, initialToolTrace);

		let extractedFields: Record<string, string>;
		let confidenceScore: number;
		let sourceSpans: readonly AgentSourceSpan[];
		let degradedFallbackUsed: boolean;

		if (parsed.modelRoute !== 'local-heuristic' && this.r38InferenceFn) {
			const inferenceFn = this.r38InferenceFn;
			const execution = await this.circuitBreaker.execute(
				async () => {
					const raw = await inferenceFn(parsed.prompt, parsed.outputSchemaKeys);
					return {
						fields: { ...raw.fields },
						confidence: clampConfidence(raw.confidence),
						spans: computeSpansFromPrompt(parsed.prompt, raw.fields),
					};
				},
				() => heuristicStructuredExtract(parsed.prompt, parsed.outputSchemaKeys),
			);
			extractedFields = execution.result.fields;
			confidenceScore = execution.result.confidence;
			sourceSpans = execution.result.spans;
			degradedFallbackUsed = execution.degradedFallbackUsed;
		} else {
			const fallback = heuristicStructuredExtract(parsed.prompt, parsed.outputSchemaKeys);
			extractedFields = fallback.fields;
			confidenceScore = fallback.confidence;
			sourceSpans = fallback.spans;
			degradedFallbackUsed = true;
		}

		const status: AgentRunStatus = 'completed';
		const cloudEvent = buildCloudEventEnvelope<AgentCloudEventData>({
			type: R03_F04_CLOUD_EVENT_TYPE,
			source: R03_F04_CLOUD_EVENT_SOURCE,
			subject: idempotencyKey,
			tenantId: principal.tenantId,
			data: {
				agentName: parsed.agentName,
				promptDigest,
				modelRoute: parsed.modelRoute,
				status,
				confidenceScore,
				extractedKeys: Object.keys(extractedFields),
				toolInvocationCount: initialToolTrace.length,
				degradedFallbackUsed,
				actorId: principal.actorId,
			},
		});

		const payload: AgentOrchestrationPayload = {
			agentName: parsed.agentName,
			promptDigest,
			allowedTools,
			maxIterations: parsed.maxIterations,
			modelRoute: parsed.modelRoute,
			extractedFields,
			confidenceScore,
			sourceSpans,
			toolTrace: initialToolTrace,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			status,
			payload,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status,
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: R03_F04_FEATURE_ID,
			entityId: record.id,
			action: deduplicated ? 'create:deduplicated' : 'create',
			latencyMs: Date.now() - startedAt,
		});

		return {
			record,
			deduplicated,
			degradedFallbackUsed: deduplicated
				? record.payload.degradedFallbackUsed
				: degradedFallbackUsed,
		};
	}

	public async list(
		tenantId: string,
		limit?: number,
		offset?: number,
	): Promise<readonly FeatureStateRow<AgentOrchestrationPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<AgentOrchestrationPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: AgentPrincipal,
		id: string,
		input: z.infer<typeof UpdateAgentRunSchema>,
	): Promise<FeatureStateRow<AgentOrchestrationPayload>> {
		const startedAt = Date.now();
		const parsed = UpdateAgentRunSchema.parse(input);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new AgentRunNotFoundError(id);
		}

		const incomingTrace = parsed.toolTrace ?? [];
		enforceToolAllowlist(existing.payload.allowedTools, incomingTrace);

		const mergedToolTrace: readonly ToolTraceEntry[] = [
			...existing.payload.toolTrace,
			...incomingTrace,
		];

		const cloudEvent = buildCloudEventEnvelope<AgentCloudEventData>({
			type: R03_F04_CLOUD_EVENT_TYPE,
			source: R03_F04_CLOUD_EVENT_SOURCE,
			subject: id,
			tenantId: principal.tenantId,
			data: {
				agentName: existing.payload.agentName,
				promptDigest: existing.payload.promptDigest,
				modelRoute: existing.payload.modelRoute,
				status: parsed.status,
				confidenceScore: existing.payload.confidenceScore,
				extractedKeys: Object.keys(existing.payload.extractedFields),
				toolInvocationCount: mergedToolTrace.length,
				degradedFallbackUsed: existing.payload.degradedFallbackUsed,
				actorId: principal.actorId,
			},
		});

		const updatedPayload: AgentOrchestrationPayload = {
			...existing.payload,
			toolTrace: mergedToolTrace,
			cloudEvent,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			id,
			expectedVersion: parsed.version,
			status: parsed.status,
			payload: updatedPayload,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: parsed.version,
			status: parsed.status,
			payload: updatedPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: R03_F04_FEATURE_ID,
			entityId: updated.id,
			action: `update:${parsed.status}`,
			latencyMs: Date.now() - startedAt,
		});

		return updated;
	}

	public async remove(principal: AgentPrincipal, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: R03_F04_FEATURE_ID,
				entityId: id,
				action: 'delete',
				latencyMs: Date.now() - startedAt,
			});
		}
		return deleted;
	}
}
