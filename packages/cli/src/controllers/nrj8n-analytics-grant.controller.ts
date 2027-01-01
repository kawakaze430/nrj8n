import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import { Get, Param, Patch, Post, ProjectScope, RestController } from '@n8n/decorators';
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
	CreateEmbeddedAnalyticsSchema,
	createEmbeddedAnalyticsTransaction,
	createNrj8nQueryExecutor,
	type EmbeddedAnalyticsPayload,
	EmbeddedAnalyticsError,
	EmbeddedAnalyticsService,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PostgresBatch5FeatureRepository,
	PostgresTenantRateLimiter,
	PostgresUsageLedgerRepository,
	SPOOFABLE_IDENTITY_HEADERS,
	type SqlQueryExecutor,
	UpdateEmbeddedAnalyticsSchema,
} from 'n8n-core';

type AnalyticsRow = NonNullable<
	Awaited<ReturnType<PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>['findById']>>
>;

function publicGrant(row: AnalyticsRow) {
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		dashboardName: row.payload.dashboardName,
		datasetId: row.payload.datasetId,
		allowedOrigins: [...row.payload.allowedOrigins],
		widgetSlugs: [...row.payload.widgetSlugs],
		embedTtlSeconds: row.payload.embedTtlSeconds,
		tokenVersion: row.payload.tokenVersion,
		renderLatencyMs: row.payload.renderLatencyMs,
		slaCompliant: row.payload.slaCompliant,
		// Native controller has no configured R37 dataset authorizer or provider RSA key.
		embedAvailable: false,
	};
}

@RestController('/nrj8n')
export class Nrj8nAnalyticsGrantController {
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
			throw new ServiceUnavailableError('NRJ8N analytics grants require PostgreSQL.');
		}
	}

	private key(req: AuthenticatedRequest): string {
		const key = req.headers['idempotency-key'];
		const occurrences = req.rawHeaders.filter(
			(value, index) => index % 2 === 0 && value.toLowerCase() === 'idempotency-key',
		).length;
		if (typeof key !== 'string' || !key.trim() || key.length > 256 || occurrences !== 1) {
			throw new BadRequestError('Exactly one valid Idempotency-Key is required.');
		}
		return key;
	}

	private coordinator() {
		return new Nrj8nMutationCoordinator({
			databaseType: this.dataSource.options.type,
			createRunner: () => this.dataSource.createQueryRunner(),
			tablePrefix: this.databaseConfig.tablePrefix,
		});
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
				throw new TooManyRequestsError('Project analytics request rate exceeded.');
			}
			return await work(db);
		} finally {
			await runner.release();
		}
	}

	private mapError(error: unknown): never {
		if (error instanceof EmbeddedAnalyticsError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
		}
		if (error instanceof Nrj8nIdempotencyConflict) {
			throw new ConflictError(error.message, undefined, { code: error.code });
		}
		throw error instanceof Error ? error : new Error('Analytics grant operation failed.');
	}

	@Post('/projects/:projectId/embedded-analytics-grants')
	@ProjectScope('project:update')
	async create(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		const key = this.key(req);
		const input = CreateEmbeddedAnalyticsSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid analytics grant.');
		await this.withAdmission(projectId, 'f23:write', res, () => Promise.resolve());
		try {
			const created = await createEmbeddedAnalyticsTransaction(
				this.coordinator(),
				{ tenantId: projectId, actorId: req.user.id },
				key,
				input.data,
			);
			res.status(created.deduplicated ? 200 : 201);
			return { ...created.result, deduplicated: created.deduplicated };
		} catch (error) {
			return this.mapError(error);
		}
	}

	@Get('/projects/:projectId/embedded-analytics-grants')
	@ProjectScope('project:update')
	async list(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		return await this.withAdmission(projectId, 'f23:read', res, async (db) => {
			const repo = new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
				db,
				'nrj8n_report_schedules_f23',
			);
			return { entries: (await repo.listByTenant(projectId, 50)).map(publicGrant), limit: 50 };
		});
	}

	@Get('/projects/:projectId/embedded-analytics-grants/:grantId')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('grantId') grantId: string,
	) {
		await this.requireProject(req, projectId);
		if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(grantId)) {
			throw new NotFoundError('Grant not found.');
		}
		return await this.withAdmission(projectId, 'f23:read', res, async (db) => {
			const repo = new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
				db,
				'nrj8n_report_schedules_f23',
			);
			const row = await repo.findById(projectId, grantId);
			if (!row) throw new NotFoundError('Grant not found.');
			return publicGrant(row);
		});
	}

	@Patch('/projects/:projectId/embedded-analytics-grants/:grantId')
	@ProjectScope('project:update')
	async update(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('grantId') grantId: string,
	) {
		await this.requireProject(req, projectId);
		if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(grantId)) {
			throw new NotFoundError('Grant not found.');
		}
		const idempotencyKey = this.key(req);
		const input = UpdateEmbeddedAnalyticsSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid grant update.');
		await this.withAdmission(projectId, 'f23:write', res, () => Promise.resolve());
		try {
			const result = await this.coordinator().execute(
				{
					tenantId: projectId,
					actorId: req.user.id,
					operation: 'nrj8n.analytics.grant.update',
					idempotencyKey,
					request: { grantId, ...input.data, embedTtlSeconds: input.data.embedTtlSeconds ?? null },
				},
				async (db) => {
					const service = new EmbeddedAnalyticsService({
						repo: new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
							db,
							'nrj8n_report_schedules_f23',
						),
						ledger: new PostgresUsageLedgerRepository(db),
					});
					const updated = await service.update(
						{ tenantId: projectId, actorId: req.user.id },
						grantId,
						input.data,
					);
					if (!updated) throw new NotFoundError('Grant not found.');
					return {
						grantId: updated.id,
						status: updated.status,
						version: updated.version,
						embedAvailable: false,
					};
				},
			);
			return { ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.mapError(error);
		}
	}

	@Post('/projects/:projectId/embedded-analytics-grants/:grantId/token')
	@ProjectScope('project:update')
	async issueToken(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	) {
		await this.requireProject(req, projectId);
		await this.withAdmission(projectId, 'f23:write', res, () => Promise.resolve());
		// No synthetic local signing secret or unverified dataset authorization.
		throw new ServiceUnavailableError(
			'R37 dataset authorization and RSA signing keys must be configured.',
		);
	}
}
