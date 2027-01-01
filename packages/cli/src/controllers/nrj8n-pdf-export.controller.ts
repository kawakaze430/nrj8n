import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import { Get, Param, Post, ProjectScope, RestController } from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Response } from 'express';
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
	}

	private async withAdmission<T>(
		projectId: string,
		bucket: string,
		res: Response,
		work: (db: SqlQueryExecutor) => Promise<T>,
	): Promise<T> {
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
		await this.requireProject(req, projectId);
		const key = req.headers['idempotency-key'];
		const occurrences = req.rawHeaders.filter(
			(value, index) => index % 2 === 0 && value.toLowerCase() === 'idempotency-key',
		).length;
		if (typeof key !== 'string' || !key.trim() || key.length > 256 || occurrences !== 1) {
			throw new BadRequestError('Exactly one valid Idempotency-Key is required.');
		}
		const input = CreatePdfExportJobSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid PDF export request.');
		await this.withAdmission(projectId, 'f24:write', res, () => Promise.resolve());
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
