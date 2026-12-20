import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch2FeatureRepository } from '../db/batch2-postgres-repository';

/**
 * Feature R03-F10: R38 Unified AI Router & DLP Guardrails.
 * Provides regex-based PII/secret DLP scanning & redaction, circuit-broken AI tier routing
 * with deterministic local SLM fallback, CloudEvents v1 emission, idempotent PostgreSQL
 * persistence, and usage ledger accounting.
 */

export const AI_ROUTER_DLP_EVENT_TYPE =
	'com.kestrel.r03.r38_unified_ai_router_dlp_guardrails.v1' as const;

const AI_ROUTER_DLP_EVENT_SOURCE = '/kestrel/r03/f10-ai-router-dlp';
const MAX_PREVIEW_LENGTH = 1024;

export const AiModelTierSchema = z.enum(['fast-slm', 'balanced', 'reasoning', 'byok-local']);
export type AiModelTier = z.infer<typeof AiModelTierSchema>;

export const DlpModeSchema = z.enum(['redact', 'block', 'audit']);
export type DlpMode = z.infer<typeof DlpModeSchema>;

export const AiRouteStatusSchema = z.enum(['routed', 'completed', 'blocked_dlp', 'fallback_local']);
export type AiRouteStatus = z.infer<typeof AiRouteStatusSchema>;

export const CreateAiRouteSchema = z.object({
	modelTier: AiModelTierSchema.default('balanced'),
	prompt: z.string().min(1).max(32000),
	maxCostUsd: z.number().min(0).max(100).default(0.5),
	maxLatencyMs: z.number().int().min(50).max(60000).default(5000),
	dlpMode: DlpModeSchema.default('redact'),
});
export type CreateAiRouteInput = z.input<typeof CreateAiRouteSchema>;
export type ParsedCreateAiRouteInput = z.output<typeof CreateAiRouteSchema>;

export const UpdateAiRouteSchema = z.object({
	version: z.number().int().min(1),
	status: AiRouteStatusSchema,
	overrideModelTier: AiModelTierSchema.optional(),
});
export type UpdateAiRouteInput = z.input<typeof UpdateAiRouteSchema>;
export type ParsedUpdateAiRouteInput = z.output<typeof UpdateAiRouteSchema>;

export interface DlpFinding {
	category: string;
	count: number;
}

export interface DlpScanResult {
	redactedText: string;
	findings: DlpFinding[];
	totalFindings: number;
	hasSensitiveData: boolean;
}

export interface AiRouterDlpPayload {
	selectedModel: string;
	modelTier: AiModelTier;
	promptDigest: string;
	redactedPromptPreview: string;
	dlpFindings: DlpFinding[];
	dlpBlocked: boolean;
	estimatedCostUsd: number;
	overheadMs: number;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	degradedFallbackUsed: boolean;
}

export interface AiRouterDlpPrincipal {
	tenantId: string;
	actorId: string;
}

export type R38RouteResult = {
	model: string;
	costUsd: number;
};

export type R38RouteFn = (tier: string) => Promise<R38RouteResult>;

export interface AiRouterDlpServiceDeps {
	repo: PostgresBatch2FeatureRepository<AiRouterDlpPayload>;
	ledger: PostgresUsageLedgerRepository;
	circuitBreaker?: SlidingWindowCircuitBreaker;
	r38RouteFn?: R38RouteFn;
}

export class DlpGuardrailError extends Error {
	public readonly statusCode = 403 as const;
	public readonly code = 'DLP_POLICY_BLOCKED' as const;
	public readonly findings: readonly DlpFinding[];

	constructor(message: string, findings: readonly DlpFinding[] = []) {
		super(message);
		this.name = 'DlpGuardrailError';
		this.findings = findings;
		Object.setPrototypeOf(this, DlpGuardrailError.prototype);
	}
}

interface DlpRule {
	readonly category: string;
	readonly pattern: RegExp;
	readonly replacement: string;
}

const DLP_RULES: readonly DlpRule[] = [
	{
		category: 'api_key',
		pattern: /(?:sk-[a-zA-Z0-9]{16,}|ghp_[a-zA-Z0-9]{16,})/g,
		replacement: '[REDACTED_KEY]',
	},
	{
		category: 'email',
		pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
		replacement: '[REDACTED_EMAIL]',
	},
	{
		category: 'credit_card',
		pattern: /(?<!\d)(?:\d{4}[-\s]?){3}\d{4}(?!\d)/g,
		replacement: '[REDACTED_CARD]',
	},
	{
		category: 'ssn',
		pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
		replacement: '[REDACTED_SSN]',
	},
];

const LOCAL_FALLBACK_ROUTE: Readonly<R38RouteResult> = {
	model: 'local-slm-fallback',
	costUsd: 0,
};

const DEFAULT_TIER_ROUTES: Readonly<Record<AiModelTier, Readonly<R38RouteResult>>> = {
	'fast-slm': { model: 'r38-slm-fast-v1', costUsd: 0.0005 },
	balanced: { model: 'r38-balanced-v1', costUsd: 0.003 },
	reasoning: { model: 'r38-reasoning-v1', costUsd: 0.015 },
	'byok-local': { model: 'local-slm-fallback', costUsd: 0 },
};

async function defaultR38RouteFn(tier: string): Promise<R38RouteResult> {
	if (tier in DEFAULT_TIER_ROUTES) {
		const matched = DEFAULT_TIER_ROUTES[tier as AiModelTier];
		return { model: matched.model, costUsd: matched.costUsd };
	}
	return { model: LOCAL_FALLBACK_ROUTE.model, costUsd: LOCAL_FALLBACK_ROUTE.costUsd };
}

export function scanAndRedactDlp(text: string): DlpScanResult {
	let redactedText = text;
	const findings: DlpFinding[] = [];
	let totalFindings = 0;

	for (const rule of DLP_RULES) {
		let count = 0;
		const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
		redactedText = redactedText.replace(regex, () => {
			count += 1;
			return rule.replacement;
		});
		if (count > 0) {
			findings.push({ category: rule.category, count });
			totalFindings += count;
		}
	}

	return {
		redactedText,
		findings,
		totalFindings,
		hasSensitiveData: totalFindings > 0,
	};
}

export class AiRouterDlpService {
	private readonly repo: PostgresBatch2FeatureRepository<AiRouterDlpPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly r38RouteFn: R38RouteFn;

	constructor(deps: AiRouterDlpServiceDeps) {
		this.repo = deps.repo;
		this.ledger = deps.ledger;
		this.circuitBreaker = deps.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.r38RouteFn = deps.r38RouteFn ?? defaultR38RouteFn;
	}

	private async resolveRouteWithFallback(
		tier: AiModelTier,
		maxCostUsd?: number,
	): Promise<{ selectedModel: string; estimatedCostUsd: number; degradedFallbackUsed: boolean }> {
		try {
			const cb = await this.circuitBreaker.execute(
				() => this.r38RouteFn(tier),
				() => LOCAL_FALLBACK_ROUTE,
			);
			const routed = cb.result;
			if (maxCostUsd !== undefined && routed.costUsd > maxCostUsd) {
				return {
					selectedModel: LOCAL_FALLBACK_ROUTE.model,
					estimatedCostUsd: LOCAL_FALLBACK_ROUTE.costUsd,
					degradedFallbackUsed: true,
				};
			}
			return {
				selectedModel: routed.model,
				estimatedCostUsd: routed.costUsd,
				degradedFallbackUsed: cb.degradedFallbackUsed,
			};
		} catch {
			return {
				selectedModel: LOCAL_FALLBACK_ROUTE.model,
				estimatedCostUsd: LOCAL_FALLBACK_ROUTE.costUsd,
				degradedFallbackUsed: true,
			};
		}
	}

	public async create(
		principal: AiRouterDlpPrincipal,
		idempotencyKey: string,
		input: CreateAiRouteInput,
	): Promise<{ record: FeatureStateRow<AiRouterDlpPayload>; deduplicated: boolean }> {
		const startedAt = performance.now();
		const parsed = CreateAiRouteSchema.parse(input);
		const scanResult = scanAndRedactDlp(parsed.prompt);

		if (parsed.dlpMode === 'block' && scanResult.totalFindings > 0) {
			throw new DlpGuardrailError(
				`DLP policy blocked request with ${scanResult.totalFindings} sensitive finding(s).`,
				scanResult.findings,
			);
		}

		const promptDigest = sha256Canonical(parsed.prompt);
		const redactedPromptPreview = scanResult.redactedText.slice(0, MAX_PREVIEW_LENGTH);

		const routeOutcome = await this.resolveRouteWithFallback(parsed.modelTier, parsed.maxCostUsd);
		const status: AiRouteStatus = routeOutcome.degradedFallbackUsed ? 'fallback_local' : 'routed';
		const overheadMs = Math.max(0, Math.round(performance.now() - startedAt));

		const cloudEvent = buildCloudEventEnvelope({
			type: AI_ROUTER_DLP_EVENT_TYPE,
			source: AI_ROUTER_DLP_EVENT_SOURCE,
			tenantId: principal.tenantId,
			subject: `${principal.tenantId}:${idempotencyKey}`,
			data: {
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				modelTier: parsed.modelTier,
				selectedModel: routeOutcome.selectedModel,
				dlpMode: parsed.dlpMode,
				dlpFindingsCount: scanResult.totalFindings,
				estimatedCostUsd: routeOutcome.estimatedCostUsd,
				degradedFallbackUsed: routeOutcome.degradedFallbackUsed,
			},
		});

		const payload: AiRouterDlpPayload = {
			selectedModel: routeOutcome.selectedModel,
			modelTier: parsed.modelTier,
			promptDigest,
			redactedPromptPreview,
			dlpFindings: scanResult.findings,
			dlpBlocked: false,
			estimatedCostUsd: routeOutcome.estimatedCostUsd,
			overheadMs,
			cloudEvent,
			degradedFallbackUsed: routeOutcome.degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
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

		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F10',
				entityId: record.id,
				action: 'ai_route_dlp_create',
				latencyMs: 0,
			});
		}

		return { record, deduplicated };
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<AiRouterDlpPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<AiRouterDlpPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: AiRouterDlpPrincipal,
		id: string,
		input: UpdateAiRouteInput,
	): Promise<FeatureStateRow<AiRouterDlpPayload> | null> {
		const startedAt = performance.now();
		const parsed = UpdateAiRouteSchema.parse(input);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		let nextModelTier: AiModelTier = existing.payload.modelTier;
		let nextSelectedModel = existing.payload.selectedModel;
		let nextEstimatedCostUsd = existing.payload.estimatedCostUsd;
		let nextDegradedFallbackUsed = existing.payload.degradedFallbackUsed;

		if (parsed.overrideModelTier !== undefined) {
			nextModelTier = parsed.overrideModelTier;
			const routeOutcome = await this.resolveRouteWithFallback(parsed.overrideModelTier);
			nextSelectedModel = routeOutcome.selectedModel;
			nextEstimatedCostUsd = routeOutcome.estimatedCostUsd;
			nextDegradedFallbackUsed = routeOutcome.degradedFallbackUsed;
		}

		const nextDlpBlocked = parsed.status === 'blocked_dlp' ? true : existing.payload.dlpBlocked;
		const overheadMs = Math.max(0, Math.round(performance.now() - startedAt));

		const cloudEvent = buildCloudEventEnvelope({
			type: AI_ROUTER_DLP_EVENT_TYPE,
			source: AI_ROUTER_DLP_EVENT_SOURCE,
			tenantId: principal.tenantId,
			subject: `${principal.tenantId}:${id}`,
			data: {
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				recordId: id,
				status: parsed.status,
				modelTier: nextModelTier,
				selectedModel: nextSelectedModel,
				estimatedCostUsd: nextEstimatedCostUsd,
				degradedFallbackUsed: nextDegradedFallbackUsed,
			},
		});

		const updatedPayload: AiRouterDlpPayload = {
			...existing.payload,
			selectedModel: nextSelectedModel,
			modelTier: nextModelTier,
			dlpBlocked: nextDlpBlocked,
			estimatedCostUsd: nextEstimatedCostUsd,
			overheadMs,
			cloudEvent,
			degradedFallbackUsed: nextDegradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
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
			featureId: 'R03-F10',
			entityId: updated.id,
			action: 'ai_route_dlp_update',
			latencyMs: 0,
		});

		return updated;
	}

	public async remove(principal: AiRouterDlpPrincipal, id: string): Promise<boolean> {
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F10',
				entityId: id,
				action: 'ai_route_dlp_remove',
				latencyMs: 0,
			});
		}
		return deleted;
	}
}
