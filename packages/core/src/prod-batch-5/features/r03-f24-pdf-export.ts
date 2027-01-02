import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch5FeatureRepository } from '../db/batch5-postgres-repository';

export const PDF_EXPORT_EVENT_TYPE =
	'com.kestrel.r03.r01_deterministic_pdf_branded_report_export.v1' as const;

const HEX_COLOR_REGEX = /^#[0-9A-Fa-f]{6}$/;
const REPORT_TAGS = new Set([
	'div',
	'p',
	'span',
	'h1',
	'h2',
	'h3',
	'h4',
	'strong',
	'em',
	'ul',
	'ol',
	'li',
	'table',
	'thead',
	'tbody',
	'tfoot',
	'tr',
	'th',
	'td',
	'br',
	'hr',
	'pre',
	'code',
	'blockquote',
]);
const VOID_TAGS = new Set(['br', 'hr']);

export const CreatePdfExportJobSchema = z.strictObject({
	reportTitle: z.string().trim().min(2).max(160),
	templateId: z
		.string()
		.trim()
		.min(2)
		.max(128)
		.regex(/^[A-Za-z0-9_.:-]+$/),
	pdfProfile: z.enum(['PDF/A-2b', 'PDF/A-3b', 'PDF-1.7']).default('PDF/A-2b'),
	brandColorHex: z.string().regex(HEX_COLOR_REGEX).default('#1A73E8'),
	htmlBody: z.string().min(1).max(200000),
	renderer: z.enum(['chromium', 'libreoffice']).default('chromium'),
	slaBudgetMs: z.number().int().min(50).max(900).default(900),
});

export const UpdatePdfExportJobSchema = z.strictObject({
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
	readonly sourceDigestSha256: string;
	readonly requestDigestSha256: string;
	readonly artifactChecksumSha256: string;
	readonly artifactRef: string | null;
	readonly artifactMimeType: 'text/html' | 'application/pdf';
	readonly renderMode: PdfRenderMode;
	readonly byteLength: number;
	/** Observed adapter latency, null if no actual PDF was rendered. */
	readonly renderLatencyMs: number | null;
	readonly artifactProofDigestSha256?: string;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export interface PdfRendererArtifact {
	/** A provider-owned opaque artifact reference; never fetched by this service. */
	artifactRef: string;
	pdfBytes: Uint8Array;
}

type PdfRenderer = (
	html: string,
	profile: string,
	context: {
		tenantId: string;
		jobId: string;
		renderer: 'chromium' | 'libreoffice';
		slaBudgetMs: number;
	},
) => Promise<PdfRendererArtifact>;

export class PdfExportError extends Error {
	readonly statusCode: number;
	readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'PdfExportError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

function unsafeMarkup(): never {
	throw new PdfExportError(
		400,
		'UNSAFE_TEMPLATE_MARKUP',
		'Only balanced, attribute-free report markup is allowed.',
	);
}

/** A deliberately restricted report DSL, not a sanitizer for general arbitrary HTML. */
export function sanitizeReportMarkup(htmlBody: string): string {
	const source = htmlBody.replace(/\r\n?/g, '\n').trim();
	if (!source || source.includes('\0')) return unsafeMarkup();
	const stack: string[] = [];
	const output: string[] = [];
	let cursor = 0;
	let tags = 0;
	for (const match of source.matchAll(/<[^>]*>|[^<]+/g)) {
		if (match.index !== cursor) return unsafeMarkup();
		const token = match[0];
		cursor += token.length;
		if (!token.startsWith('<')) {
			// Preserve these safe canonical entities, without ever reinterpreting text as markup.
			output.push(token.replace(/&(?!(?:amp|lt|gt|quot|#39);)/g, '&amp;').replace(/>/g, '&gt;'));
			continue;
		}
		const tag = /^<\s*(\/?)\s*([a-z][a-z0-9]*)\s*(\/?)>$/i.exec(token);
		if (!tag) return unsafeMarkup();
		const name = tag[2].toLowerCase();
		if (!REPORT_TAGS.has(name) || ++tags > 10000) return unsafeMarkup();
		const closing = tag[1] === '/';
		const selfClosing = tag[3] === '/';
		if (VOID_TAGS.has(name)) {
			if (closing) return unsafeMarkup();
			output.push(`<${name}>`);
		} else if (closing) {
			if (selfClosing || stack.pop() !== name) return unsafeMarkup();
			output.push(`</${name}>`);
		} else {
			if (selfClosing || stack.length >= 64) return unsafeMarkup();
			stack.push(name);
			output.push(`<${name}>`);
		}
	}
	if (cursor !== source.length || stack.length !== 0) return unsafeMarkup();
	return output.join('');
}

function serializeCanonicalHtmlAst(params: {
	reportTitle: string;
	templateId: string;
	pdfProfile: 'PDF/A-2b' | 'PDF/A-3b' | 'PDF-1.7';
	brandColorHex: string;
	htmlBody: string;
}): string {
	if (!HEX_COLOR_REGEX.test(params.brandColorHex)) return unsafeMarkup();
	const escapedAttribute = (value: string) =>
		value
			.replace(/&/g, '&amp;')
			.replace(/"/g, '&quot;')
			.replace(/</g, '&lt;')
			.replace(/>/g, '&gt;');
	const escapedTitle = params.reportTitle
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;');
	return [
		'<!DOCTYPE html>',
		`<html data-template-id="${escapedAttribute(params.templateId)}" data-pdf-profile="${escapedAttribute(params.pdfProfile)}">`,
		'<head><meta charset="utf-8" />',
		"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">",
		`<title>${escapedTitle}</title>`,
		`<style>:root{--brand:${params.brandColorHex.toUpperCase()};}</style></head>`,
		`<body>${params.htmlBody}</body>`,
		'</html>',
	].join('');
}

function digestBytes(bytes: string | Uint8Array): string {
	return createHash('sha256').update(bytes).digest('hex');
}

function sourceDigest(canonicalHtml: string, profile: string, renderer: string): string {
	return sha256Canonical({ canonicalHtml, profile, renderer });
}

function verifyProviderArtifact(artifact: PdfRendererArtifact) {
	if (
		!(artifact.pdfBytes instanceof Uint8Array) ||
		artifact.pdfBytes.byteLength > 64 * 1024 * 1024
	) {
		throw new PdfExportError(502, 'INVALID_R01_ARTIFACT', 'Invalid PDF bytes.');
	}
	const bytes = Buffer.from(artifact.pdfBytes);
	if (
		typeof artifact.artifactRef !== 'string' ||
		!artifact.artifactRef.trim() ||
		artifact.artifactRef.length > 512 ||
		bytes.length < 16 ||
		bytes.length > 64 * 1024 * 1024 ||
		!bytes.subarray(0, 5).equals(Buffer.from('%PDF-')) ||
		!bytes.subarray(Math.max(0, bytes.length - 1024)).includes(Buffer.from('%%EOF'))
	) {
		throw new PdfExportError(
			502,
			'INVALID_R01_ARTIFACT',
			'The renderer did not return a verifiable PDF artifact.',
		);
	}
	// This verifies transport shape and actual byte digest, not PDF/A conformance.
	return {
		artifactRef: artifact.artifactRef,
		artifactChecksumSha256: digestBytes(bytes),
		byteLength: bytes.length,
	};
}

type Principal = { tenantId: string; actorId: string };
type PdfRow = FeatureStateRow<PdfExportJobPayload>;

function validateScope(principal: Principal, key: string): void {
	if (!principal.tenantId.trim() || !principal.actorId.trim() || !key.trim() || key.length > 256) {
		throw new PdfExportError(
			400,
			'INVALID_EXPORT_SCOPE',
			'A valid tenant, actor and key are required.',
		);
	}
}

export class PdfExportService {
	private readonly repo: PostgresBatch5FeatureRepository<PdfExportJobPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly renderPdfFn?: PdfRenderer;

	constructor(params: {
		repo: PostgresBatch5FeatureRepository<PdfExportJobPayload>;
		ledger: PostgresUsageLedgerRepository;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		renderPdfFn?: PdfRenderer;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.renderPdfFn = params.renderPdfFn;
	}

	private replay(record: PdfRow, requestDigestSha256: string) {
		if (record.payload.requestDigestSha256 !== requestDigestSha256) {
			throw new PdfExportError(
				409,
				'IDEMPOTENCY_PAYLOAD_CONFLICT',
				'The key already identifies another export.',
			);
		}
		return {
			record,
			deduplicated: true,
			degradedFallbackUsed: record.payload.degradedFallbackUsed,
		};
	}

	async create(principal: Principal, idempotencyKey: string, rawInput: CreatePdfExportJobInput) {
		const startMs = Date.now();
		validateScope(principal, idempotencyKey);
		const input = CreatePdfExportJobSchema.parse(rawInput);
		const htmlBody = sanitizeReportMarkup(input.htmlBody);
		const brandColorHex = input.brandColorHex.toUpperCase();
		const canonicalHtml = serializeCanonicalHtmlAst({ ...input, htmlBody, brandColorHex });
		const sourceDigestSha256 = sourceDigest(canonicalHtml, input.pdfProfile, input.renderer);
		const requestDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			sourceDigestSha256,
			slaBudgetMs: input.slaBudgetMs,
		});
		const previous = await this.repo.findByIdempotencyKey(principal.tenantId, idempotencyKey);
		if (previous) return this.replay(previous, requestDigestSha256);
		const artifactChecksumSha256 = digestBytes(canonicalHtml);
		const cloudEvent = buildCloudEventEnvelope({
			type: PDF_EXPORT_EVENT_TYPE,
			source: '/nrj8n/exports/pdf',
			subject: `${input.templateId}:${sourceDigestSha256.slice(0, 16)}`,
			tenantId: principal.tenantId,
			data: {
				templateId: input.templateId,
				pdfProfile: input.pdfProfile,
				renderMode: 'deterministic-html-fallback',
				artifactChecksumSha256,
			},
		});
		const payload: PdfExportJobPayload = {
			...input,
			brandColorHex,
			htmlBody,
			canonicalHtml,
			sourceDigestSha256,
			requestDigestSha256,
			artifactChecksumSha256,
			artifactRef: null,
			artifactMimeType: 'text/html',
			renderMode: 'deterministic-html-fallback',
			byteLength: Buffer.byteLength(canonicalHtml, 'utf8'),
			renderLatencyMs: null,
			cloudEvent,
			degradedFallbackUsed: true,
		};
		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			requestDigestSha256,
			artifactChecksumSha256,
		});
		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: 'queued',
			payload,
			auditChecksum,
		});
		if (deduplicated) return this.replay(record, requestDigestSha256);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F24',
			entityId: record.id,
			action: 'create',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		const render = this.renderPdfFn;
		if (!render) return { record, deduplicated: false, degradedFallbackUsed: true };
		const startedRendering = Date.now();
		const outcome = await this.circuitBreaker.execute<ReturnType<
			typeof verifyProviderArtifact
		> | null>(
			async () => {
				const artifact = await render(canonicalHtml, input.pdfProfile, {
					tenantId: principal.tenantId,
					jobId: record.id,
					renderer: input.renderer,
					slaBudgetMs: input.slaBudgetMs,
				});
				return verifyProviderArtifact(artifact);
			},
			() => null,
		);
		if (!outcome.result || outcome.degradedFallbackUsed) {
			return { record, deduplicated: false, degradedFallbackUsed: true };
		}
		const rendered = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id: record.id,
			expectedVersion: record.version,
			status: 'rendered',
			payload: {
				...payload,
				...outcome.result,
				artifactMimeType: 'application/pdf',
				renderMode: 'r01-renderer',
				renderLatencyMs: Math.max(0, Date.now() - startedRendering),
				degradedFallbackUsed: false,
				cloudEvent: buildCloudEventEnvelope({
					type: PDF_EXPORT_EVENT_TYPE,
					source: '/nrj8n/exports/pdf',
					subject: record.id,
					tenantId: principal.tenantId,
					data: {
						renderMode: 'r01-renderer',
						artifactChecksumSha256: outcome.result.artifactChecksumSha256,
					},
				}),
			},
			auditChecksum: sha256Canonical({
				requestDigestSha256,
				status: 'rendered',
				artifactChecksumSha256: outcome.result.artifactChecksumSha256,
			}),
		});
		return { record: rendered, deduplicated: false, degradedFallbackUsed: false };
	}

	async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}

	async update(principal: Principal, id: string, rawInput: UpdatePdfExportJobInput) {
		const startMs = Date.now();
		const input = UpdatePdfExportJobSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;
		if (existing.status === 'archived') {
			throw new PdfExportError(409, 'EXPORT_ARCHIVED', 'Archived export cannot be changed.');
		}
		const old = existing.payload;
		const brandColorHex = (input.brandColorHex ?? old.brandColorHex).toUpperCase();
		const htmlBody = sanitizeReportMarkup(old.htmlBody);
		const canonicalHtml = serializeCanonicalHtmlAst({ ...old, htmlBody, brandColorHex });
		const sourceDigestSha256 = sourceDigest(canonicalHtml, old.pdfProfile, old.renderer);
		const changed = sourceDigestSha256 !== old.sourceDigestSha256;
		if (
			input.status === 'rendered' &&
			(changed || old.artifactMimeType !== 'application/pdf' || !old.artifactRef)
		) {
			throw new PdfExportError(
				409,
				'RENDER_REQUIRED',
				'A rendered status requires a verified current PDF artifact.',
			);
		}
		const nextPayload: PdfExportJobPayload = changed
			? {
					...old,
					brandColorHex,
					htmlBody,
					canonicalHtml,
					sourceDigestSha256,
					artifactChecksumSha256: digestBytes(canonicalHtml),
					artifactRef: null,
					artifactMimeType: 'text/html',
					renderMode: 'deterministic-html-fallback',
					byteLength: Buffer.byteLength(canonicalHtml, 'utf8'),
					renderLatencyMs: null,
					degradedFallbackUsed: true,
				}
			: old;
		if (changed && input.status !== 'queued') {
			throw new PdfExportError(
				409,
				'RENDER_REQUIRED',
				'Changed branding must be queued for rendering.',
			);
		}
		const status = input.status;
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status,
			payload: {
				...nextPayload,
				cloudEvent: buildCloudEventEnvelope({
					type: PDF_EXPORT_EVENT_TYPE,
					source: '/nrj8n/exports/pdf',
					subject: id,
					tenantId: principal.tenantId,
					data: {
						status,
						renderMode: nextPayload.renderMode,
						artifactChecksumSha256: nextPayload.artifactChecksumSha256,
					},
				}),
			},
			auditChecksum: sha256Canonical({
				id,
				tenantId: principal.tenantId,
				status,
				version: input.version + 1,
				artifactChecksumSha256: nextPayload.artifactChecksumSha256,
			}),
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

	async delete(principal: Principal, id: string): Promise<boolean> {
		const startMs = Date.now();
		const record = await this.repo.findById(principal.tenantId, id);
		if (!record) return false;
		if (!['archived', 'failed'].includes(record.status)) {
			throw new PdfExportError(409, 'EXPORT_ACTIVE', 'Archive or fail the export before deletion.');
		}
		const deleted = await this.repo.deleteVersioned(principal.tenantId, id, record.version);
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

/** Atomic local manifest and R01 render intent; no external call inside the transaction. */
export async function createPdfExportTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: Principal,
	idempotencyKey: string,
	rawInput: CreatePdfExportJobInput,
) {
	validateScope(principal, idempotencyKey);
	const input = CreatePdfExportJobSchema.parse(rawInput);
	const htmlBody = sanitizeReportMarkup(input.htmlBody);
	const canonicalHtml = serializeCanonicalHtmlAst({ ...input, htmlBody });
	return await coordinator.execute(
		{
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			operation: 'nrj8n.pdf-export.create',
			idempotencyKey,
			request: {
				sourceDigest: sourceDigest(canonicalHtml, input.pdfProfile, input.renderer),
				slaBudgetMs: input.slaBudgetMs,
			},
		},
		async (db) => {
			const service = new PdfExportService({
				repo: new PostgresBatch5FeatureRepository<PdfExportJobPayload>(
					db,
					'nrj8n_document_export_jobs_f24',
				),
				ledger: new PostgresUsageLedgerRepository(db),
			});
			const created = await service.create(principal, idempotencyKey, input);
			await new PostgresNrj8nOutbox(db).enqueue({
				tenantId: principal.tenantId,
				eventKey: `pdf-render:${created.record.id}`,
				topic: 'nrj8n.pdf-export.render',
				payload: {
					jobId: created.record.id,
					actorId: principal.actorId,
					sourceDigestSha256: created.record.payload.sourceDigestSha256,
				},
			});
			return {
				jobId: created.record.id,
				status: created.record.status,
				version: created.record.version,
			};
		},
	);
}

/** Recompute the original authenticated request and immutable canonical source
 * before it leaves the tenant boundary. No caller-provided HTML is forwarded. */
export function assertQueuedPdfRender(row: PdfRow, principal: Principal, sourceHash: string) {
	const p = row.payload;
	const parsed = CreatePdfExportJobSchema.parse({
		reportTitle: p.reportTitle,
		templateId: p.templateId,
		pdfProfile: p.pdfProfile,
		brandColorHex: p.brandColorHex,
		htmlBody: p.htmlBody,
		renderer: p.renderer,
		slaBudgetMs: p.slaBudgetMs,
	});
	const canonicalHtml = serializeCanonicalHtmlAst({
		...parsed,
		htmlBody: sanitizeReportMarkup(parsed.htmlBody),
	});
	const digest = sourceDigest(canonicalHtml, parsed.pdfProfile, parsed.renderer);
	const requestDigest = sha256Canonical({
		tenantId: principal.tenantId,
		actorId: principal.actorId,
		sourceDigestSha256: digest,
		slaBudgetMs: parsed.slaBudgetMs,
	});
	if (
		row.tenantId !== principal.tenantId ||
		row.status !== 'queued' ||
		row.version !== 1 ||
		p.canonicalHtml !== canonicalHtml ||
		p.sourceDigestSha256 !== digest ||
		digest !== sourceHash ||
		p.requestDigestSha256 !== requestDigest ||
		p.artifactChecksumSha256 !== digestBytes(canonicalHtml) ||
		p.artifactMimeType !== 'text/html' ||
		p.artifactRef !== null ||
		p.renderMode !== 'deterministic-html-fallback' ||
		!Object.is(p.degradedFallbackUsed, true) ||
		p.renderLatencyMs !== null ||
		p.byteLength !== Buffer.byteLength(canonicalHtml, 'utf8') ||
		row.auditChecksum !==
			sha256Canonical({
				tenantId: principal.tenantId,
				idempotencyKey: row.idempotencyKey,
				requestDigestSha256: requestDigest,
				artifactChecksumSha256: p.artifactChecksumSha256,
			})
	) {
		throw new PdfExportError(409, 'PDF_RENDER_INTEGRITY', 'Export source integrity check failed.');
	}
	return canonicalHtml;
}

export function durableRenderedPdf(
	row: PdfRow,
	artifact: PdfRendererArtifact,
	proofDigest: string,
	latencyMs: number,
) {
	const verified = verifyProviderArtifact(artifact);
	if (!/^[a-f0-9]{64}$/.test(proofDigest) || !Number.isSafeInteger(latencyMs) || latencyMs < 0) {
		throw new PdfExportError(502, 'INVALID_R01_ARTIFACT', 'Invalid PDF render evidence.');
	}
	const payload: PdfExportJobPayload = {
		...row.payload,
		...verified,
		artifactRef: 'nrj8n-pdf:' + row.id,
		artifactMimeType: 'application/pdf',
		renderMode: 'r01-renderer',
		renderLatencyMs: latencyMs,
		artifactProofDigestSha256: proofDigest,
		degradedFallbackUsed: false,
		cloudEvent: buildCloudEventEnvelope({
			type: PDF_EXPORT_EVENT_TYPE,
			source: '/nrj8n/exports/pdf',
			subject: row.id,
			tenantId: row.tenantId,
			data: {
				renderMode: 'r01-renderer',
				artifactChecksumSha256: verified.artifactChecksumSha256,
				artifactProofDigestSha256: proofDigest,
			},
		}),
	};
	return {
		payload,
		auditChecksum: sha256Canonical({
			tenantId: row.tenantId,
			jobId: row.id,
			requestDigestSha256: payload.requestDigestSha256,
			artifactChecksumSha256: payload.artifactChecksumSha256,
			proofDigest,
			status: 'rendered',
			version: row.version + 1,
		}),
	};
}

export function assertDurablePdfManifest(row: PdfRow, proofDigest: string) {
	const p = row.payload;
	if (
		row.status !== 'rendered' ||
		p.renderMode !== 'r01-renderer' ||
		p.artifactMimeType !== 'application/pdf' ||
		p.artifactRef !== 'nrj8n-pdf:' + row.id ||
		p.artifactProofDigestSha256 !== proofDigest ||
		row.auditChecksum !==
			sha256Canonical({
				tenantId: row.tenantId,
				jobId: row.id,
				requestDigestSha256: p.requestDigestSha256,
				artifactChecksumSha256: p.artifactChecksumSha256,
				proofDigest,
				status: 'rendered',
				version: row.version,
			})
	)
		throw new PdfExportError(409, 'PDF_ARTIFACT_INTEGRITY', 'PDF manifest evidence invalid.');
}

export function checkedPdfFallback(row: PdfRow) {
	const p = row.payload;
	const html = serializeCanonicalHtmlAst({
		reportTitle: p.reportTitle,
		templateId: p.templateId,
		pdfProfile: p.pdfProfile,
		brandColorHex: p.brandColorHex,
		htmlBody: sanitizeReportMarkup(p.htmlBody),
	});
	if (
		row.status !== 'queued' ||
		p.canonicalHtml !== html ||
		p.artifactMimeType !== 'text/html' ||
		p.renderMode !== 'deterministic-html-fallback' ||
		p.artifactRef !== null ||
		p.sourceDigestSha256 !== sourceDigest(html, p.pdfProfile, p.renderer) ||
		p.artifactChecksumSha256 !== digestBytes(html) ||
		p.byteLength !== Buffer.byteLength(html, 'utf8')
	) {
		throw new PdfExportError(409, 'PDF_FALLBACK_INTEGRITY', 'PDF fallback integrity invalid.');
	}
	return Buffer.from(html, 'utf8');
}
