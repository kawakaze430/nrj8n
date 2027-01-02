import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import {
	Get,
	Param,
	Post,
	ProjectScope,
	RestController,
	RootLevelController,
} from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Response } from 'express';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';
import {
	CreatePdfExportJobSchema,
	createNrj8nQueryExecutor,
	createPdfExportTransaction,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PdfExportError,
	type PdfExportJobPayload,
	PostgresBatch5FeatureRepository,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
	type SqlQueryExecutor,
} from 'n8n-core';

import { Nrj8nR01PdfHost } from '@/services/nrj8n-r01-pdf-host';

type PdfRow = NonNullable<
	Awaited<ReturnType<PostgresBatch5FeatureRepository<PdfExportJobPayload>['findById']>>
>;

function publicJob(row: PdfRow) {
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		reportTitle: row.payload.reportTitle,
		templateId: row.payload.templateId,
		pdfProfile: row.payload.pdfProfile,
		artifactRef: row.payload.artifactRef,
		artifactMimeType: row.payload.artifactMimeType,
		artifactChecksumSha256: row.payload.artifactChecksumSha256,
		artifactProofDigestSha256: row.payload.artifactProofDigestSha256 ?? null,
		renderMode: row.payload.renderMode,
		byteLength: row.payload.byteLength,
		renderLatencyMs: row.payload.renderLatencyMs,
		degradedFallbackUsed: row.payload.degradedFallbackUsed,
		createdAt: row.createdAt,
		updatedAt: row.updatedAt,
	};
}

/** Native tenant-scoped R01 export intent, not an independent PDF renderer. */
@RestController('/nrj8n')
export class Nrj8nPdfExportController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
		private readonly host: Nrj8nR01PdfHost,
	) {}

	private async requireProject(req: AuthenticatedRequest, projectId: string) {
		for (const [header, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			) {
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
			}
		}
		if (!(await this.projectRepository.existsBy({ id: projectId }))) {
			throw new NotFoundError('Project not found.');
		}
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres') {
			throw new ServiceUnavailableError('NRJ8N PDF export requires PostgreSQL.');
		}
		if (!(await this.host.authorizeUser({ tenantId: projectId, actorId: req.user.id })))
			throw new ForbiddenError('Project PDF export access denied.');
	}

	private async withAdmission<T>(
		projectId: string,
		bucket: string,
		res: Response,
		work: (db: SqlQueryExecutor) => Promise<T>,
	): Promise<T> {
		res.setHeader('Cache-Control', 'no-store');
		const runner = this.dataSource.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, this.databaseConfig.tablePrefix);
			const limiter = new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 1 });
			const decision = await limiter.consume(projectId, bucket);
			if (!decision.allowed) {
				res.setHeader('Retry-After', String(decision.retryAfterSeconds));
				throw new TooManyRequestsError('Project PDF export request rate exceeded.');
			}
			return await work(db);
		} finally {
			await runner.release();
		}
	}

	@Post('/projects/:projectId/pdf-export-jobs')
	@ProjectScope('project:update')
	async create(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		return await this.createFromInput(req, res, projectId, req.body);
	}

	async createFromInput(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		rawInput: unknown,
	) {
		await this.requireProject(req, projectId);
		const key = req.headers['idempotency-key'];
		const occurrences = req.rawHeaders.filter(
			(value, index) => index % 2 === 0 && value.toLowerCase() === 'idempotency-key',
		).length;
		if (
			typeof key !== 'string' ||
			!key.trim() ||
			Buffer.byteLength(key, 'utf8') > 255 ||
			key.includes('\0') ||
			occurrences !== 1
		) {
			throw new BadRequestError('Exactly one valid Idempotency-Key is required.');
		}
		const input = CreatePdfExportJobSchema.safeParse(rawInput);
		if (!input.success) throw new BadRequestError('Invalid PDF export request.');
		await this.withAdmission(projectId, 'f24:write', res, async () => undefined);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: this.dataSource.options.type,
			createRunner: () => this.dataSource.createQueryRunner(),
			tablePrefix: this.databaseConfig.tablePrefix,
		});
		try {
			const created = await createPdfExportTransaction(
				coordinator,
				{ tenantId: projectId, actorId: req.user.id },
				key,
				input.data,
			);
			res.status(created.deduplicated ? 200 : 201);
			return { ...created.result, deduplicated: created.deduplicated };
		} catch (error) {
			if (error instanceof PdfExportError && error.statusCode === 400) {
				throw new BadRequestError(error.message);
			}
			if (
				error instanceof Nrj8nIdempotencyConflict ||
				(error instanceof PdfExportError && error.statusCode === 409)
			) {
				throw new ConflictError(error.message, undefined, { code: error.code });
			}
			throw error;
		}
	}

	@Get('/projects/:projectId/pdf-export-jobs')
	@ProjectScope('project:update')
	async list(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		return await this.withAdmission(projectId, 'f24:read', res, async (db) => {
			const repo = new PostgresBatch5FeatureRepository<PdfExportJobPayload>(
				db,
				'nrj8n_document_export_jobs_f24',
			);
			const rows = await repo.listByTenant(projectId, 50);
			return { entries: rows.map(publicJob), limit: 50 };
		});
	}

	@Get('/projects/:projectId/pdf-export-jobs/:jobId')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('jobId') jobId: string,
	) {
		await this.requireProject(req, projectId);
		return await this.withAdmission(projectId, 'f24:read', res, async (db) => {
			const repo = new PostgresBatch5FeatureRepository<PdfExportJobPayload>(
				db,
				'nrj8n_document_export_jobs_f24',
			);
			if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(jobId)) {
				throw new NotFoundError('Export job not found.');
			}
			const row = await repo.findById(projectId, jobId);
			if (!row) throw new NotFoundError('Export job not found.');
			// Returned as JSON text, never rendered in a privileged browser origin.
			return {
				...publicJob(row),
				htmlFallback:
					row.payload.artifactMimeType === 'text/html' ? row.payload.canonicalHtml : null,
			};
		});
	}
}

const ExportId = z.string().uuid();
const progressStreams = new Map<string, number>();
function reservePdfStream(tenant: string, actor: string) {
	const scopes = ['all', 'tenant:' + tenant, 'actor:' + tenant + ':' + actor],
		limits = [128, 16, 4];
	if (scopes.some((key, index) => (progressStreams.get(key) ?? 0) >= limits[index]))
		throw new TooManyRequestsError('Too many PDF progress streams.');
	for (const key of scopes) progressStreams.set(key, (progressStreams.get(key) ?? 0) + 1);
	let released = false;
	return () => {
		if (released) return;
		released = true;
		for (const key of scopes) {
			const n = (progressStreams.get(key) ?? 1) - 1;
			if (n === 0) progressStreams.delete(key);
			else progressStreams.set(key, n);
		}
	};
}

/** Canonical v2 project surface; old REST compatibility delegates to the same
 * authorization and transactional intent. No browser receives an unverified PDF. */
@RootLevelController('/api/v2/nrj8n/r01-deterministic-pdf-branded-report-export')
export class Nrj8nR01PdfController {
	constructor(
		private readonly legacy: Nrj8nPdfExportController,
		private readonly host: Nrj8nR01PdfHost,
	) {}
	private async admitted(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		id: string,
		bucket: string,
	) {
		for (const [header, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			)
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		}
		if (!ExportId.safeParse(id).success) throw new NotFoundError('Export job not found.');
		const p = { tenantId: projectId, actorId: req.user.id };
		try {
			const admission = await this.host.admit(p, bucket);
			if (!admission.allowed) {
				res.setHeader('Retry-After', String(admission.retryAfterSeconds));
				throw new TooManyRequestsError('Project PDF export request rate exceeded.');
			}
		} catch (error) {
			return this.fail(error);
		}
		res.setHeader('Cache-Control', 'no-store');
		return p;
	}
	private fail(error: unknown): never {
		if (error instanceof PdfExportError) {
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			throw new ServiceUnavailableError('Native PDF export unavailable.');
		}
		if (
			error instanceof NotFoundError ||
			error instanceof ForbiddenError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native PDF export unavailable.');
	}
	@Post('/:projectId')
	@ProjectScope('project:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const input = z
			.object({ schemaVersion: z.literal(1), export: CreatePdfExportJobSchema })
			.strict()
			.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid versioned PDF export request.');
		return {
			schemaVersion: 1,
			...(await this.legacy.createFromInput(req, res, projectId, input.data.export)),
		};
	}
	@Get('/:projectId')
	@ProjectScope('project:update')
	async list(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		return { schemaVersion: 1, ...(await this.legacy.list(req, res, projectId)) };
	}
	@Get('/:projectId/:jobId')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('jobId') jobId: string,
	): Promise<unknown> {
		return { schemaVersion: 1, ...(await this.legacy.read(req, res, projectId, jobId)) };
	}
	@Get('/:projectId/:jobId/download')
	@ProjectScope('project:update')
	async download(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('jobId') jobId: string,
	): Promise<unknown> {
		const p = await this.admitted(req, res, projectId, jobId, 'download');
		try {
			const artifact = await this.host.download(p, jobId);
			if (!artifact) throw new NotFoundError('Export artifact not found.');
			res.setHeader('Content-Type', artifact.mimeType);
			res.setHeader(
				'Content-Disposition',
				'attachment; filename="report-' + jobId + '.' + artifact.extension + '"',
			);
			res.setHeader('Content-Length', String(artifact.bytes.byteLength));
			res.setHeader('X-Content-Type-Options', 'nosniff');
			res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");
			return Readable.from([artifact.bytes]);
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:jobId/progress')
	@ProjectScope('project:update')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('jobId') jobId: string,
	): Promise<unknown> {
		const p = await this.admitted(req, res, projectId, jobId, 'progress');
		try {
			if (!(await this.host.snapshot(p, jobId))) throw new NotFoundError('Export job not found.');
			const release = reservePdfStream(projectId, p.actorId),
				abort = new AbortController(),
				host = this.host;
			const close = () => {
				abort.abort();
				release();
			};
			res.once('close', close);
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('X-Accel-Buffering', 'no');
			async function* frames() {
				const deadline = Date.now() + 15000;
				let version = 0;
				try {
					while (!abort.signal.aborted && Date.now() < deadline) {
						const row = await host.snapshot(p, jobId);
						if (!row) return;
						if (row.version !== version) {
							version = row.version;
							yield 'id: ' +
								version +
								'\nevent: progress\ndata: ' +
								JSON.stringify({ schemaVersion: 1, ...row }) +
								'\n\n';
						} else yield ': heartbeat\n\n';
						if (row.status !== 'queued') return;
						await sleep(1000, undefined, { signal: abort.signal });
					}
				} catch {
					return;
				} finally {
					res.off('close', close);
					release();
				}
			}
			return Readable.from(frames());
		} catch (error) {
			return this.fail(error);
		}
	}
}
