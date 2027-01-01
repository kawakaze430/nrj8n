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
import type { PostgresBatch11FeatureRepository } from '../db/batch11-postgres-repository';

export const CDC_INGESTOR_EVENT_TYPE =
	'com.kestrel.r03.native_cdc_streaming_search_graphrag_ingestor.v1';

export const ALLOWED_CDC_SOURCES = [
	'postgres_wal',
	'google_drive',
	'slack',
	'notion',
	'git',
	'arxiv',
] as const;

export type CdcSourceType = (typeof ALLOWED_CDC_SOURCES)[number];

export class CdcIngestorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CdcIngestorError';
	}
}

export const CreateCdcBatchSchema = z.object({
	sourceType: z.string().min(2).max(64),
	streamName: z.string().min(3).max(128),
	microBatchSize: z.number().int().min(1).max(10000),
	r22AclTags: z.array(z.string().min(2).max(64)).default([]),
	targets: z
		.array(z.enum(['r24_meilisearch', 'r42_lightrag']))
		.min(1)
		.default(['r24_meilisearch', 'r42_lightrag']),
	sampleDocuments: z.array(z.string().min(1).max(2000)).min(1).max(20),
	queuePressurePercent: z.number().min(0).max(100).default(25),
	endToEndLatencyMs: z.number().positive().max(60000).default(1200),
});

export const UpdateCdcBatchSchema = z.object({
	version: z.number().int().min(1),
	streamStatus: z.enum(['streaming', 'paused', 'backpressured', 'completed']),
	queuePressurePercent: z.number().min(0).max(100).optional(),
});

export type CreateCdcBatchInput = z.infer<typeof CreateCdcBatchSchema>;
export type UpdateCdcBatchInput = z.infer<typeof UpdateCdcBatchSchema>;

export interface CdcIngestorPayload {
	sourceType: CdcSourceType;
	streamName: string;
	microBatchSize: number;
	r22AclTags: readonly string[];
	targets: ReadonlyArray<'r24_meilisearch' | 'r42_lightrag'>;
	scrubbedSampleDocuments: readonly string[];
	piiRedactedCount: number;
	queuePressurePercent: number;
	endToEndLatencyMs: number;
	latencySlaMet: boolean;
	streamStatus: 'streaming' | 'paused' | 'backpressured' | 'completed';
	batchDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const SECRET_RE = /\b(?:sk-[A-Za-z0-9]{12,}|Bearer\s+[A-Za-z0-9._-]{12,})\b/g;

function scrubPiiDocuments(docs: readonly string[]): {
	scrubbed: string[];
	redactedCount: number;
} {
	let redactedCount = 0;
	const scrubbed = docs.map((doc) => {
		let next = doc;
		next = next.replace(EMAIL_RE, () => {
			redactedCount += 1;
			return '[REDACTED_EMAIL]';
		});
		next = next.replace(SSN_RE, () => {
			redactedCount += 1;
			return '[REDACTED_SSN]';
		});
		next = next.replace(SECRET_RE, () => {
			redactedCount += 1;
			return '[REDACTED_SECRET]';
		});
		return next;
	});
	return { scrubbed, redactedCount };
}

export class CdcIngestorService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch11FeatureRepository<CdcIngestorPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateCdcBatchInput,
	): Promise<{
		record: FeatureStateRow<CdcIngestorPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateCdcBatchSchema.parse(rawInput);

		if (!(ALLOWED_CDC_SOURCES as readonly string[]).includes(input.sourceType)) {
			throw new CdcIngestorError(
				400,
				'CDC_SOURCE_UNSUPPORTED',
				`Unsupported CDC source '${input.sourceType}'. Allowed: ${ALLOWED_CDC_SOURCES.join(', ')}.`,
			);
		}
		const sourceType = input.sourceType as CdcSourceType;

		if (input.microBatchSize < 500 || input.microBatchSize > 2000) {
			throw new CdcIngestorError(
				400,
				'CDC_MICROBATCH_OUT_OF_RANGE',
				'CDC micro-batch size must be between 500 and 2000 documents.',
			);
		}

		if (input.r22AclTags.length === 0) {
			throw new CdcIngestorError(
				400,
				'CDC_ACL_TAGS_REQUIRED',
				'At least one R22 ACL tag is required before indexing into R24/R42.',
			);
		}

		if (input.queuePressurePercent >= 95) {
			throw new CdcIngestorError(
				429,
				'CDC_BACKPRESSURE_ACTIVE',
				`CDC ingestion backpressure triggered at ${input.queuePressurePercent}% queue pressure.`,
			);
		}

		const { result: scrubbedResult, degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => scrubPiiDocuments(input.sampleDocuments),
			() => scrubPiiDocuments(input.sampleDocuments),
		);

		const latencySlaMet = input.endToEndLatencyMs < 5000;
		const streamStatus: 'streaming' | 'backpressured' =
			input.queuePressurePercent >= 80 ? 'backpressured' : 'streaming';

		const batchDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			sourceType,
			streamName: input.streamName,
			microBatchSize: input.microBatchSize,
			r22AclTags: input.r22AclTags,
			scrubbedSampleDocuments: scrubbedResult.scrubbed,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: CDC_INGESTOR_EVENT_TYPE,
			source: `/tenants/${principal.tenantId}/cdc-ingestor/${sourceType}`,
			subject: input.streamName,
			tenantId: principal.tenantId,
			data: {
				sourceType,
				streamName: input.streamName,
				microBatchSize: input.microBatchSize,
				targets: input.targets,
				piiRedactedCount: scrubbedResult.redactedCount,
				latencySlaMet,
				batchDigestSha256,
			},
		});

		const payload: CdcIngestorPayload = {
			sourceType,
			streamName: input.streamName,
			microBatchSize: input.microBatchSize,
			r22AclTags: input.r22AclTags,
			targets: input.targets,
			scrubbedSampleDocuments: scrubbedResult.scrubbed,
			piiRedactedCount: scrubbedResult.redactedCount,
			queuePressurePercent: input.queuePressurePercent,
			endToEndLatencyMs: input.endToEndLatencyMs,
			latencySlaMet,
			streamStatus,
			batchDigestSha256,
			degradedFallbackUsed,
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(1, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F52',
				entityId: row.id,
				action: 'create',
				latencyMs,
			});
		}

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		principal: { tenantId: string },
		limit = 50,
		offset = 0,
	): Promise<{ items: ReadonlyArray<FeatureStateRow<CdcIngestorPayload>>; latencyMs: number }> {
		const startedAt = Date.now();
		const items = await this.repo.listByTenant(principal.tenantId, limit, offset);
		return { items, latencyMs: Math.max(1, Date.now() - startedAt) };
	}

	async getById(
		principal: { tenantId: string },
		id: string,
	): Promise<{ record: FeatureStateRow<CdcIngestorPayload> | null; latencyMs: number }> {
		const startedAt = Date.now();
		const record = await this.repo.findById(principal.tenantId, id);
		return { record, latencyMs: Math.max(1, Date.now() - startedAt) };
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateCdcBatchInput,
	): Promise<{ record: FeatureStateRow<CdcIngestorPayload> | null; latencyMs: number }> {
		const startedAt = Date.now();
		const input = UpdateCdcBatchSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(1, Date.now() - startedAt) };
		}

		const nextPressure = input.queuePressurePercent ?? existing.payload.queuePressurePercent;
		const nextPayload: CdcIngestorPayload = {
			...existing.payload,
			streamStatus: input.streamStatus,
			queuePressurePercent: nextPressure,
			cloudEvent: buildCloudEventEnvelope({
				type: CDC_INGESTOR_EVENT_TYPE,
				source: `/tenants/${principal.tenantId}/cdc-ingestor/${existing.payload.sourceType}`,
				subject: existing.payload.streamName,
				tenantId: principal.tenantId,
				data: {
					streamStatus: input.streamStatus,
					queuePressurePercent: nextPressure,
				},
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});

		const latencyMs = Math.max(1, Date.now() - startedAt);
		if (updated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F52',
				entityId: id,
				action: 'update',
				latencyMs,
			});
		}

		return { record: updated, latencyMs };
	}

	async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(1, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F52',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
