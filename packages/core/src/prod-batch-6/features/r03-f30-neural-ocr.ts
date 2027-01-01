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
import type { PostgresBatch6FeatureRepository } from '../db/batch6-postgres-repository';

export const NEURAL_OCR_EVENT_TYPE = 'com.kestrel.r03.r34_neural_ocr_r43_attachment_ingestion.v1';

export type NeuralOcrEngine = 'tesseract-cpu' | 'paddle-ocr' | 'surya-layout' | 'minicpm-v';

export class NeuralOcrError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'NeuralOcrError';
	}
}

export const WordBBoxSchema = z.object({
	text: z.string().min(1).max(256),
	x: z.number().min(0).max(1),
	y: z.number().min(0).max(1),
	w: z.number().gt(0).max(1),
	h: z.number().gt(0).max(1),
	confidence: z.number().min(0).max(1),
});

export const CreateNeuralOcrSchema = z.object({
	filename: z.string().min(1).max(255),
	mimeType: z.enum(['application/pdf', 'image/png', 'image/jpeg', 'image/tiff']),
	pageCount: z.number().int().min(1).max(500).default(1),
	hasComplexTables: z.boolean().default(false),
	rawContentBase64: z.string().min(4).max(65536),
	wordBoxes: z.array(WordBBoxSchema).min(1).max(200),
	tableRows: z
		.array(z.array(z.string().max(256)).min(1).max(20))
		.max(100)
		.default([]),
	simulatedMsPerPage: z.number().min(0).max(5000).default(95),
});

export const UpdateNeuralOcrSchema = z.object({
	version: z.number().int().min(1),
	reviewStatus: z.enum(['pending', 'verified', 'quarantined']).optional(),
	correctedMarkdownTable: z.string().max(16384).optional(),
});

export type WordBBox = z.infer<typeof WordBBoxSchema>;
export type CreateNeuralOcrInput = z.infer<typeof CreateNeuralOcrSchema>;
export type UpdateNeuralOcrInput = z.infer<typeof UpdateNeuralOcrSchema>;

export interface NeuralOcrPayload {
	filename: string;
	mimeType: 'application/pdf' | 'image/png' | 'image/jpeg' | 'image/tiff';
	pageCount: number;
	hasComplexTables: boolean;
	attachmentSha256: string;
	wordBoxes: WordBBox[];
	avgConfidence: number;
	selectedEngine: NeuralOcrEngine;
	executedEngine: NeuralOcrEngine;
	markdownTable: string;
	extractedText: string;
	msPerPage: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	reviewStatus: 'pending' | 'verified' | 'quarantined';
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type RunNeuralOcrFn = (params: {
	filename: string;
	engine: string;
	pageCount: number;
}) => Promise<{ msPerPage: number }>;

export function selectConfidenceRoutedEngine(
	avgConfidence: number,
	hasComplexTables: boolean,
): 'tesseract-cpu' | 'paddle-ocr' | 'surya-layout' | 'minicpm-v' {
	if (avgConfidence < 0.65) {
		return 'minicpm-v';
	}
	if (hasComplexTables) {
		return 'surya-layout';
	}
	if (avgConfidence < 0.82) {
		return 'paddle-ocr';
	}
	return 'tesseract-cpu';
}

function escapeMarkdownCell(cell: string): string {
	return cell.replaceAll('|', '\\|').trim();
}

function formatMarkdownTable(tableRows: ReadonlyArray<readonly string[]>): string {
	if (tableRows.length === 0) {
		return '';
	}
	const columnCount = tableRows.reduce((max, row) => Math.max(max, row.length), 0);
	const normalizeRow = (row: readonly string[]): string => {
		const cells: string[] = [];
		for (let i = 0; i < columnCount; i++) {
			cells.push(escapeMarkdownCell(row[i] ?? ''));
		}
		return `| ${cells.join(' | ')} |`;
	};

	const header = tableRows[0];
	if (!header) {
		return '';
	}
	const separator = `| ${Array.from({ length: columnCount }, () => '---').join(' | ')} |`;
	const bodyRows = tableRows.slice(1).map((row) => normalizeRow(row));
	return [normalizeRow(header), separator, ...bodyRows].join('\n');
}

export class NeuralOcrService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch6FeatureRepository<NeuralOcrPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly runNeuralOcrFn?: (params: {
			filename: string;
			engine: string;
			pageCount: number;
		}) => Promise<{ msPerPage: number }>,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateNeuralOcrInput,
	): Promise<{
		record: FeatureStateRow<NeuralOcrPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateNeuralOcrSchema.parse(rawInput);

		for (let i = 0; i < input.wordBoxes.length; i++) {
			const box = input.wordBoxes[i];
			if (!box) {
				continue;
			}
			if (box.x + box.w > 1.0001 || box.y + box.h > 1.0001) {
				throw new NeuralOcrError(
					400,
					'INVALID_BBOX_BOUNDS',
					`Word bounding box at index ${i} ('${box.text}') exceeds normalized [0, 1] page bounds (x+w=${box.x + box.w}, y+h=${box.y + box.h}).`,
				);
			}
		}

		const attachmentSha256 = sha256Canonical({
			filename: input.filename,
			mimeType: input.mimeType,
			rawContentBase64: input.rawContentBase64,
		});

		const confidenceSum = input.wordBoxes.reduce((sum, box) => sum + box.confidence, 0);
		const avgConfidence = Number((confidenceSum / input.wordBoxes.length).toFixed(4));
		const selectedEngine = selectConfidenceRoutedEngine(avgConfidence, input.hasComplexTables);
		const markdownTable = formatMarkdownTable(input.tableRows);
		const extractedText = input.wordBoxes.map((box) => box.text).join(' ');

		const { result: ocrOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			msPerPage: number;
			executedEngine: NeuralOcrEngine;
		}>(
			async () => {
				if (this.runNeuralOcrFn) {
					const executed = await this.runNeuralOcrFn({
						filename: input.filename,
						engine: selectedEngine,
						pageCount: input.pageCount,
					});
					return { msPerPage: executed.msPerPage, executedEngine: selectedEngine };
				}
				return { msPerPage: input.simulatedMsPerPage, executedEngine: selectedEngine };
			},
			() => ({
				msPerPage: Math.max(1, Math.round((Date.now() - startedAt) / input.pageCount)),
				executedEngine: 'tesseract-cpu',
			}),
		);

		const slaTargetMet = ocrOutcome.msPerPage < 180;
		const cloudEvent = buildCloudEventEnvelope({
			type: NEURAL_OCR_EVENT_TYPE,
			source: '/nrj8n/docs/neural-ocr',
			subject: `${input.filename}:${attachmentSha256.slice(0, 16)}`,
			tenantId: principal.tenantId,
			data: {
				filename: input.filename,
				mimeType: input.mimeType,
				pageCount: input.pageCount,
				hasComplexTables: input.hasComplexTables,
				avgConfidence,
				selectedEngine,
				executedEngine: ocrOutcome.executedEngine,
				msPerPage: ocrOutcome.msPerPage,
				slaTargetMet,
				degradedFallbackUsed,
				reviewStatus: 'pending',
			},
		});

		const payload: NeuralOcrPayload = {
			filename: input.filename,
			mimeType: input.mimeType,
			pageCount: input.pageCount,
			hasComplexTables: input.hasComplexTables,
			attachmentSha256,
			wordBoxes: input.wordBoxes,
			avgConfidence,
			selectedEngine,
			executedEngine: ocrOutcome.executedEngine,
			markdownTable,
			extractedText,
			msPerPage: ocrOutcome.msPerPage,
			slaTargetMet,
			degradedFallbackUsed,
			reviewStatus: 'pending',
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F30',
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
	): Promise<ReadonlyArray<FeatureStateRow<NeuralOcrPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string): Promise<FeatureStateRow<NeuralOcrPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateNeuralOcrInput,
	): Promise<{ record: FeatureStateRow<NeuralOcrPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateNeuralOcrSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const reviewStatus = input.reviewStatus ?? existing.payload.reviewStatus;
		const markdownTable = input.correctedMarkdownTable ?? existing.payload.markdownTable;

		const nextPayload: NeuralOcrPayload = {
			...existing.payload,
			reviewStatus,
			markdownTable,
			cloudEvent: buildCloudEventEnvelope({
				type: NEURAL_OCR_EVENT_TYPE,
				source: '/nrj8n/docs/neural-ocr',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					reviewStatus,
					markdownTableUpdated: input.correctedMarkdownTable !== undefined,
				},
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});
		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F30',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F30',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
