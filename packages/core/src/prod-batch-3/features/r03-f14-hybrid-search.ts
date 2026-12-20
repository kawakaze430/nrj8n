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
import type { PostgresBatch3FeatureRepository } from '../db/batch3-postgres-repository';

export const HYBRID_SEARCH_EVENT_TYPE =
	'com.kestrel.r03.r24_hybrid_lexical_vector_search_adapter.v1' as const;

export const HYBRID_SEARCH_FEATURE_ID = 'R03-F14' as const;

export const CreateSearchIndexSchema = z.object({
	indexName: z.string().trim().min(1).max(128),
	documentId: z.string().trim().min(1).max(256),
	contentText: z.string().min(1).max(16000),
	embeddingDim: z.number().int().min(8).max(4096).default(1536),
	lexicalWeight: z.number().min(0).max(1).default(0.5),
	vectorWeight: z.number().min(0).max(1).default(0.5),
});

export type CreateSearchIndexInput = z.infer<typeof CreateSearchIndexSchema>;

export const SearchIndexStatusSchema = z.enum([
	'indexed',
	'reindexing',
	'degraded_lexical',
	'archived',
]);

export type SearchIndexStatus = z.infer<typeof SearchIndexStatusSchema>;

export const UpdateSearchIndexSchema = z.object({
	version: z.number().int().min(1),
	status: SearchIndexStatusSchema,
	lexicalWeight: z.number().min(0).max(1).optional(),
	vectorWeight: z.number().min(0).max(1).optional(),
});

export type UpdateSearchIndexInput = z.infer<typeof UpdateSearchIndexSchema>;

export interface HybridSearchPrincipal {
	tenantId: string;
	actorId: string;
}

export interface HybridSearchPayload {
	indexName: string;
	documentId: string;
	contentDigestSha256: string;
	tokenCount: number;
	embeddingDim: number;
	lexicalWeight: number;
	vectorWeight: number;
	rrfBaselineScore: number;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	degradedFallbackUsed: boolean;
}

export interface CreateSearchIndexResult {
	record: FeatureStateRow<HybridSearchPayload>;
	deduplicated: boolean;
	degradedFallbackUsed: boolean;
}

export function computeReciprocalRankFusion(
	lexicalRank: number,
	vectorRank: number,
	k = 60,
): number {
	if (
		!Number.isFinite(lexicalRank) ||
		!Number.isFinite(vectorRank) ||
		!Number.isFinite(k) ||
		lexicalRank <= 0 ||
		vectorRank <= 0 ||
		k < 0
	) {
		throw new RangeError(
			'Ranks must be finite positive numbers and k must be a finite non-negative number.',
		);
	}
	return 1 / (k + lexicalRank) + 1 / (k + vectorRank);
}

function countTokens(contentText: string): number {
	const trimmed = contentText.trim();
	if (trimmed.length === 0) {
		return 0;
	}
	return trimmed.split(/\s+/).length;
}

export class HybridSearchService {
	private readonly repo: PostgresBatch3FeatureRepository<HybridSearchPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly vectorEmbedFn?: (text: string, dim: number) => Promise<number>;

	constructor(
		repo: PostgresBatch3FeatureRepository<HybridSearchPayload>,
		ledger: PostgresUsageLedgerRepository,
		circuitBreaker: SlidingWindowCircuitBreaker = new SlidingWindowCircuitBreaker(),
		vectorEmbedFn?: (text: string, dim: number) => Promise<number>,
	) {
		this.repo = repo;
		this.ledger = ledger;
		this.circuitBreaker = circuitBreaker;
		this.vectorEmbedFn = vectorEmbedFn;
	}

	public async create(
		principal: HybridSearchPrincipal,
		idempotencyKey: string,
		rawInput: unknown,
	): Promise<CreateSearchIndexResult> {
		const startedAt = Date.now();
		const parsed = CreateSearchIndexSchema.parse(rawInput);
		const contentDigestSha256 = sha256Canonical({
			indexName: parsed.indexName,
			documentId: parsed.documentId,
			contentText: parsed.contentText,
		});
		const tokenCount = countTokens(parsed.contentText);

		const { result: embedScore, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				if (this.vectorEmbedFn) {
					return this.vectorEmbedFn(parsed.contentText, parsed.embeddingDim);
				}
				return 1;
			},
			() => 0,
		);

		const status: SearchIndexStatus = degradedFallbackUsed ? 'degraded_lexical' : 'indexed';
		const effectiveVectorRank = degradedFallbackUsed || embedScore <= 0 ? 1000 : 1;
		const rrfBaselineScore = computeReciprocalRankFusion(1, effectiveVectorRank);

		const cloudEvent: CloudEventEnvelope<Record<string, unknown>> = buildCloudEventEnvelope({
			type: HYBRID_SEARCH_EVENT_TYPE,
			source: '/kestrel/r03/r24-hybrid-search',
			subject: `${parsed.indexName}:${parsed.documentId}`,
			tenantId: principal.tenantId,
			data: {
				indexName: parsed.indexName,
				documentId: parsed.documentId,
				contentDigestSha256,
				tokenCount,
				embeddingDim: parsed.embeddingDim,
				lexicalWeight: parsed.lexicalWeight,
				vectorWeight: parsed.vectorWeight,
				rrfBaselineScore,
				degradedFallbackUsed,
				status,
			},
		});

		const payload: HybridSearchPayload = {
			indexName: parsed.indexName,
			documentId: parsed.documentId,
			contentDigestSha256,
			tokenCount,
			embeddingDim: parsed.embeddingDim,
			lexicalWeight: parsed.lexicalWeight,
			vectorWeight: parsed.vectorWeight,
			rrfBaselineScore,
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
			featureId: HYBRID_SEARCH_FEATURE_ID,
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Date.now() - startedAt,
		});

		return {
			record,
			deduplicated,
			degradedFallbackUsed,
		};
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<HybridSearchPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<HybridSearchPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: HybridSearchPrincipal,
		id: string,
		rawInput: unknown,
	): Promise<FeatureStateRow<HybridSearchPayload>> {
		const startedAt = Date.now();
		const parsed = UpdateSearchIndexSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new Error(`Hybrid search index record not found: ${id}`);
		}

		const nextLexicalWeight = parsed.lexicalWeight ?? existing.payload.lexicalWeight;
		const nextVectorWeight = parsed.vectorWeight ?? existing.payload.vectorWeight;
		const nextDegraded =
			parsed.status === 'degraded_lexical' ? true : existing.payload.degradedFallbackUsed;

		const cloudEvent: CloudEventEnvelope<Record<string, unknown>> = buildCloudEventEnvelope({
			type: HYBRID_SEARCH_EVENT_TYPE,
			source: '/kestrel/r03/r24-hybrid-search',
			subject: `${existing.payload.indexName}:${existing.payload.documentId}`,
			tenantId: principal.tenantId,
			data: {
				indexName: existing.payload.indexName,
				documentId: existing.payload.documentId,
				contentDigestSha256: existing.payload.contentDigestSha256,
				tokenCount: existing.payload.tokenCount,
				embeddingDim: existing.payload.embeddingDim,
				lexicalWeight: nextLexicalWeight,
				vectorWeight: nextVectorWeight,
				rrfBaselineScore: existing.payload.rrfBaselineScore,
				degradedFallbackUsed: nextDegraded,
				status: parsed.status,
			},
		});

		const updatedPayload: HybridSearchPayload = {
			...existing.payload,
			lexicalWeight: nextLexicalWeight,
			vectorWeight: nextVectorWeight,
			degradedFallbackUsed: nextDegraded,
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
			featureId: HYBRID_SEARCH_FEATURE_ID,
			entityId: updated.id,
			action: 'update',
			latencyMs: Date.now() - startedAt,
		});

		return updated;
	}

	public async remove(principal: HybridSearchPrincipal, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: HYBRID_SEARCH_FEATURE_ID,
			entityId: id,
			action: deleted ? 'delete' : 'delete_noop',
			latencyMs: Date.now() - startedAt,
		});

		return deleted;
	}
}
