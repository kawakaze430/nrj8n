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
import type { PostgresBatch13FeatureRepository } from '../db/batch13-postgres-repository';

export const STREAMING_ITERATOR_EVENT_TYPE =
	'com.kestrel.r03.streaming_large_file_parquet_csv_zero_oom_iterator.v1';

export class StreamingIteratorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'StreamingIteratorError';
	}
}

export const CreateStreamingIteratorSchema = z.object({
	workflowId: z.string().min(3).max(128),
	sourceUri: z.string().min(8).max(2048),
	fileFormat: z.enum(['csv', 'parquet', 'jsonl']),
	fileSizeGb: z.number().positive().max(1000).default(5),
	totalRows: z.number().int().min(1).max(1_000_000_000).default(20_000_000),
	chunkSizeRows: z.number().int().min(100).max(500_000).default(50_000),
	workerRamMb: z.number().positive().max(512).default(42),
	downstreamService: z.enum(['r01', 'r34', 'r43', 'r37']).default('r37'),
});

export const UpdateStreamingIteratorSchema = z.object({
	version: z.number().int().min(1),
	processedChunks: z.number().int().min(0),
	streamStatus: z.enum(['streaming', 'paused', 'completed']),
});

export type CreateStreamingIteratorInput = z.infer<typeof CreateStreamingIteratorSchema>;
export type UpdateStreamingIteratorInput = z.infer<typeof UpdateStreamingIteratorSchema>;

export interface StreamingIteratorPayload {
	workflowId: string;
	sourceUri: string;
	fileFormat: 'csv' | 'parquet' | 'jsonl';
	fileSizeGb: number;
	totalRows: number;
	chunkSizeRows: number;
	totalChunks: number;
	processedChunks: number;
	workerRamMb: number;
	constantRamSlaMet: boolean;
	oomCount: 0;
	downstreamService: 'r01' | 'r34' | 'r43' | 'r37';
	streamStatus: 'streaming' | 'paused' | 'completed';
	envelopeDigestSha256: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export class StreamingIteratorService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch13FeatureRepository<StreamingIteratorPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateStreamingIteratorInput,
	): Promise<{
		record: FeatureStateRow<StreamingIteratorPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateStreamingIteratorSchema.parse(rawInput);

		if (!input.sourceUri.startsWith('s3://') && !input.sourceUri.startsWith('https://')) {
			throw new StreamingIteratorError(
				400,
				'STREAM_INVALID_URI',
				'sourceUri must be a pass-by-reference s3:// or https:// presigned URI.',
			);
		}

		if (input.workerRamMb >= 64) {
			throw new StreamingIteratorError(
				400,
				'STREAM_MEMORY_LIMIT_EXCEEDED',
				`Zero-OOM iterator requires workerRamMb < 64MB (received ${input.workerRamMb}MB).`,
			);
		}

		const totalChunks = Math.ceil(input.totalRows / input.chunkSizeRows);
		const { result: envelopeDigestSha256, degradedFallbackUsed } =
			await this.circuitBreaker.execute(
				async () =>
					sha256Canonical({
						tenantId: principal.tenantId,
						workflowId: input.workflowId,
						sourceUri: input.sourceUri,
						fileFormat: input.fileFormat,
						totalChunks,
					}),
				() =>
					sha256Canonical({
						tenantId: principal.tenantId,
						workflowId: input.workflowId,
						totalChunks,
					}),
			);

		const cloudEvent = buildCloudEventEnvelope({
			type: STREAMING_ITERATOR_EVENT_TYPE,
			source: `/tenants/${principal.tenantId}/stream-iterator/${input.workflowId}`,
			subject: input.fileFormat,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				fileFormat: input.fileFormat,
				fileSizeGb: input.fileSizeGb,
				totalChunks,
				workerRamMb: input.workerRamMb,
				oomCount: 0,
			},
		});

		const payload: StreamingIteratorPayload = {
			workflowId: input.workflowId,
			sourceUri: input.sourceUri,
			fileFormat: input.fileFormat,
			fileSizeGb: input.fileSizeGb,
			totalRows: input.totalRows,
			chunkSizeRows: input.chunkSizeRows,
			totalChunks,
			processedChunks: 0,
			workerRamMb: input.workerRamMb,
			constantRamSlaMet: input.workerRamMb < 64,
			oomCount: 0,
			downstreamService: input.downstreamService,
			streamStatus: 'streaming',
			envelopeDigestSha256,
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
				featureId: 'R03-F62',
				entityId: row.id,
				action: 'create',
				latencyMs,
			});
		}
		return { record: row, deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<StreamingIteratorPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<StreamingIteratorPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateStreamingIteratorInput,
	): Promise<{ record: FeatureStateRow<StreamingIteratorPayload> | null; latencyMs: number }> {
		const startedAt = Date.now();
		const input = UpdateStreamingIteratorSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return { record: null, latencyMs: Math.max(1, Date.now() - startedAt) };
		}

		if (input.processedChunks > existing.payload.totalChunks) {
			throw new StreamingIteratorError(
				400,
				'STREAM_CHUNK_OUT_OF_RANGE',
				`processedChunks (${input.processedChunks}) exceeds totalChunks (${existing.payload.totalChunks}).`,
			);
		}

		const nextPayload: StreamingIteratorPayload = {
			...existing.payload,
			processedChunks: input.processedChunks,
			streamStatus: input.streamStatus,
			cloudEvent: buildCloudEventEnvelope({
				type: STREAMING_ITERATOR_EVENT_TYPE,
				source: `/tenants/${principal.tenantId}/stream-iterator/${existing.payload.workflowId}`,
				subject: existing.payload.fileFormat,
				tenantId: principal.tenantId,
				data: {
					processedChunks: input.processedChunks,
					totalChunks: existing.payload.totalChunks,
					streamStatus: input.streamStatus,
					oomCount: 0,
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
				featureId: 'R03-F62',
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
				featureId: 'R03-F62',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
