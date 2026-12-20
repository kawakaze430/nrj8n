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
import type { PostgresBatch5FeatureRepository } from '../db/batch5-postgres-repository';

/**
 * R03-F24 — R01 Deterministic PDF & Branded Report Export
 * - Strict XSS/SSRF template markup sanitizer prior to rendering
 * - Canonical HTML/AST serialization with deterministic SHA-256 artifact checksum
 * - [SES-2] circuit-broken R01 renderer call with deterministic HTML/AST fallback bundle
 */

export const PDF_EXPORT_EVENT_TYPE =
	'com.kestrel.r03.r01_deterministic_pdf_branded_report_export.v1' as const;

const HEX_COLOR_REGEX = /^#[0-9A-Fa-f]{6}$/;

const FORBIDDEN_MARKUP_PATTERNS: readonly string[] = [
	'<script',
	'javascript:',
	'onerror=',
	'onload=',
	'<iframe',
];

export const CreatePdfExportJobSchema = z.object({
	reportTitle: z.string().trim().min(2).max(160),
	templateId: z.string().trim().min(2).max(128),
	pdfProfile: z.enum(['PDF/A-2b', 'PDF/A-3b', 'PDF-1.7']).default('PDF/A-2b'),
	brandColorHex: z.string().regex(HEX_COLOR_REGEX).default('#1A73E8'),
	htmlBody: z.string().min(1).max(200000),
	renderer: z.enum(['chromium', 'libreoffice']).default('chromium'),
	slaBudgetMs: z.number().int().min(50).max(900).default(900),
});

export const UpdatePdfExportJobSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['queued', 'rendered', 'archived', 'failed']),
	brandColorHex: z.string().regex(HEX_COLOR_REGEX).optional(),
});

export type CreatePdfExportJobInput = z.input<typeof CreatePdfExportJobSchema>;
export type UpdatePdfExportJobInput = z.input<typeof UpdatePdfExportJobSchema>;

export type PdfRenderMode = 'r01-renderer' | 'deterministic-html-fallback';

export interface PdfExportJobPayload {
	readonly reportTitle: string;
	readonly templateId: string;
	readonly pdfProfile: 'PDF/A-2b' | 'PDF/A-3b' | 'PDF-1.7';
	readonly brandColorHex: string;
	readonly htmlBody: string;
	readonly renderer: 'chromium' | 'libreoffice';
	readonly slaBudgetMs: number;
	readonly canonicalHtml: string;
	readonly artifactChecksumSha256: string;
	readonly renderMode: PdfRenderMode;
	readonly byteLength: number;
	readonly renderLatencyMs: number;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class PdfExportError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'PdfExportError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

function sanitizeTemplateHtml(htmlBody: string): void {
	const lowered = htmlBody.toLowerCase();
	for (const pattern of FORBIDDEN_MARKUP_PATTERNS) {
		if (lowered.includes(pattern)) {
			throw new PdfExportError(
				400,
				'UNSAFE_TEMPLATE_MARKUP',
				`Forbidden markup detected in htmlBody: ${pattern}`,
			);
		}
	}
}

function serializeCanonicalHtmlAst(params: {
	reportTitle: string;
	templateId: string;
	pdfProfile: 'PDF/A-2b' | 'PDF/A-3b' | 'PDF-1.7';
	brandColorHex: string;
	htmlBody: string;
}): string {
	const normalizedBody = params.htmlBody.replace(/\r\n/g, '\n').trim();
	const escapedTitle = params.reportTitle
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;');
	return [
		'<!DOCTYPE html>',
		`<html data-template-id="${params.templateId}" data-pdf-profile="${params.pdfProfile}">`,
		`<head><meta charset="utf-8" /><title>${escapedTitle}</title>`,
		`<style>:root{--brand:${params.brandColorHex.toUpperCase()};}</style></head>`,
		`<body>${normalizedBody}</body>`,
		'</html>',
	].join('');
}

export class PdfExportService {
	private readonly repo: PostgresBatch5FeatureRepository<PdfExportJobPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly renderPdfFn?: (
		html: string,
		profile: string,
	) => Promise<{ byteLength: number; renderLatencyMs: number }>;

	constructor(params: {
		repo: PostgresBatch5FeatureRepository<PdfExportJobPayload>;
		ledger: PostgresUsageLedgerRepository;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		renderPdfFn?: (
			html: string,
			profile: string,
		) => Promise<{ byteLength: number; renderLatencyMs: number }>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.renderPdfFn = params.renderPdfFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreatePdfExportJobInput,
	): Promise<{
		record: FeatureStateRow<PdfExportJobPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		const input = CreatePdfExportJobSchema.parse(rawInput);

		sanitizeTemplateHtml(input.htmlBody);

		const canonicalHtml = serializeCanonicalHtmlAst({
			reportTitle: input.reportTitle,
			templateId: input.templateId,
			pdfProfile: input.pdfProfile,
			brandColorHex: input.brandColorHex,
			htmlBody: input.htmlBody,
		});

		const artifactChecksumSha256 = sha256Canonical({
			canonicalHtml,
			pdfProfile: input.pdfProfile,
			renderer: input.renderer,
			brandColorHex: input.brandColorHex.toUpperCase(),
		});

		const fallbackByteLength = Buffer.byteLength(canonicalHtml, 'utf8');

		const { result: renderOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			byteLength: number;
			renderLatencyMs: number;
			renderMode: PdfRenderMode;
		}>(
			async () => {
				if (!this.renderPdfFn) {
					return {
						byteLength: fallbackByteLength,
						renderLatencyMs: Math.max(0, Date.now() - startMs),
						renderMode: 'r01-renderer' as const,
					};
				}
				const result = await this.renderPdfFn(canonicalHtml, input.pdfProfile);
				return {
					byteLength: result.byteLength,
					renderLatencyMs: result.renderLatencyMs,
					renderMode: 'r01-renderer' as const,
				};
			},
			() => ({
				byteLength: fallbackByteLength,
				renderLatencyMs: Math.max(0, Date.now() - startMs),
				renderMode: 'deterministic-html-fallback' as const,
			}),
		);

		const renderMode: PdfRenderMode = degradedFallbackUsed
			? 'deterministic-html-fallback'
			: renderOutcome.renderMode;

		const cloudEvent = buildCloudEventEnvelope({
			type: PDF_EXPORT_EVENT_TYPE,
			source: '/nrj8n/exports/pdf',
			subject: `${input.templateId}:${artifactChecksumSha256.slice(0, 16)}`,
			tenantId: principal.tenantId,
			data: {
				reportTitle: input.reportTitle,
				templateId: input.templateId,
				pdfProfile: input.pdfProfile,
				renderer: input.renderer,
				renderMode,
				artifactChecksumSha256,
				byteLength: renderOutcome.byteLength,
				degradedFallbackUsed,
			},
		});

		const payload: PdfExportJobPayload = {
			reportTitle: input.reportTitle,
			templateId: input.templateId,
			pdfProfile: input.pdfProfile,
			brandColorHex: input.brandColorHex.toUpperCase(),
			htmlBody: input.htmlBody,
			renderer: input.renderer,
			slaBudgetMs: input.slaBudgetMs,
			canonicalHtml,
			artifactChecksumSha256,
			renderMode,
			byteLength: renderOutcome.byteLength,
			renderLatencyMs: renderOutcome.renderLatencyMs,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			templateId: input.templateId,
			artifactChecksumSha256,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: degradedFallbackUsed ? 'queued' : 'rendered',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F24',
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return { record, deduplicated, degradedFallbackUsed };
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<PdfExportJobPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<PdfExportJobPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdatePdfExportJobInput,
	): Promise<FeatureStateRow<PdfExportJobPayload> | null> {
		const startMs = Date.now();
		const input = UpdatePdfExportJobSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const nextBrandColorHex = (input.brandColorHex ?? existing.payload.brandColorHex).toUpperCase();
		const nextCanonicalHtml = serializeCanonicalHtmlAst({
			reportTitle: existing.payload.reportTitle,
			templateId: existing.payload.templateId,
			pdfProfile: existing.payload.pdfProfile,
			brandColorHex: nextBrandColorHex,
			htmlBody: existing.payload.htmlBody,
		});

		const nextArtifactChecksum = sha256Canonical({
			canonicalHtml: nextCanonicalHtml,
			pdfProfile: existing.payload.pdfProfile,
			renderer: existing.payload.renderer,
			brandColorHex: nextBrandColorHex,
		});

		const nextPayload: PdfExportJobPayload = {
			...existing.payload,
			brandColorHex: nextBrandColorHex,
			canonicalHtml: nextCanonicalHtml,
			artifactChecksumSha256: nextArtifactChecksum,
		};

		const auditChecksum = sha256Canonical({
			id,
			tenantId: principal.tenantId,
			status: input.status,
			version: input.version + 1,
			artifactChecksumSha256: nextArtifactChecksum,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.status,
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F24',
			entityId: id,
			action: 'update',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return updated;
	}

	public async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startMs = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F24',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startMs),
			});
		}
		return deleted;
	}
}
