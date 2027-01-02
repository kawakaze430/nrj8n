import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	ProjectRepository,
	type AuthenticatedRequest,
} from '@n8n/db';
import {
	Get,
	Param,
	Patch,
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
import {
	CreateEmbeddedAnalyticsSchema,
	createEmbeddedAnalyticsTransaction,
	createNrj8nQueryExecutor,
	type EmbeddedAnalyticsPayload,
	EmbeddedAnalyticsError,
	EmbeddedAnalyticsService,
	EMBEDDED_ANALYTICS_EVENT_TYPE,
	normalizeEmbedOrigin,
	PostgresNrj8nOutbox,
	scheduleAnalyticsRefresh,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PostgresBatch5FeatureRepository,
	PostgresTenantRateLimiter,
	PostgresUsageLedgerRepository,
	SPOOFABLE_IDENTITY_HEADERS,
	type SqlQueryExecutor,
	UpdateEmbeddedAnalyticsSchema,
} from 'n8n-core';
import { z } from 'zod';
import { userHasScopes } from '@/permissions.ee/check-access';
import { Nrj8nR37Provider } from '@/services/nrj8n-r37-provider';

const TokenRequest = z.object({ origin: z.string().url().max(2048) }).strict();
const WidgetRequest = z
	.object({
		origin: z.string().url().max(2048),
		widget: z.string().regex(/^[A-Za-z0-9_.-]{1,128}$/),
	})
	.strict();
const grantIdValid = (id: string) =>
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);

type AnalyticsRow = NonNullable<
	Awaited<ReturnType<PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>['findById']>>
>;

function publicGrant(row: AnalyticsRow, configured: boolean) {
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		dashboardName: row.payload.dashboardName,
		datasetId: row.payload.datasetId,
		allowedOrigins: [...row.payload.allowedOrigins],
		widgetSlugs: [...row.payload.widgetSlugs],
		embedTtlSeconds: row.payload.embedTtlSeconds,
		refreshCron: row.payload.refreshCron,
		tokenVersion: row.payload.tokenVersion,
		renderLatencyMs: row.payload.renderLatencyMs,
		slaCompliant: row.payload.slaCompliant,
		// Configuration is not an authorization decision; token mint and every render recheck R37.
		embedAvailable: configured && row.status === 'active',
	};
}

@RestController('/nrj8n')
export class Nrj8nAnalyticsGrantController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
		private readonly provider: Nrj8nR37Provider,
	) {}

	private async requireProject(req: AuthenticatedRequest, projectId: string, write = true) {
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
		const manager = this.dataSource.manager,
			actor = await manager.findOne(Person, {
				where: { id: req.user.id, disabled: false },
				relations: { role: true, authIdentities: true },
			});
		if (
			!actor ||
			actor.isPending ||
			actor.sessionGeneration !== (req.user as Person).sessionGeneration ||
			!(await manager.findOneBy(ProjectRelation, { projectId, userId: actor.id })) ||
			!(await userHasScopes(
				actor,
				[write ? 'project:update' : 'project:read'],
				false,
				{ projectId },
				manager,
			))
		)
			throw new ForbiddenError('Project analytics access denied.');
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
		// Never retain a read connection across a provider call or a subsequent
		// native membership recheck. The hosted constrained pool can otherwise deadlock.
		const source = this.dataSource;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, structured) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, structured);
					} finally {
						await runner.release();
					}
				},
			},
			this.databaseConfig.tablePrefix,
		);
		const limiter = new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 1 });
		const decision = await limiter.consume(projectId, bucket);
		if (!decision.allowed) {
			res.setHeader('Retry-After', String(decision.retryAfterSeconds));
			throw new TooManyRequestsError('Project analytics request rate exceeded.');
		}
		return await work(db);
	}

	private mapError(error: unknown): never {
		if (error instanceof EmbeddedAnalyticsError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode >= 500) throw new ServiceUnavailableError('R37 analytics unavailable.');
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
		}
		if (error instanceof Nrj8nIdempotencyConflict) {
			throw new ConflictError(error.message, undefined, { code: error.code });
		}
		if (
			error instanceof BadRequestError ||
			error instanceof ConflictError ||
			error instanceof ForbiddenError ||
			error instanceof NotFoundError ||
			error instanceof TooManyRequestsError ||
			error instanceof ServiceUnavailableError
		)
			throw error;
		if (error instanceof z.ZodError) throw new BadRequestError('Invalid analytics request.');
		throw new ServiceUnavailableError('Analytics grant operation unavailable.');
	}

	@Post('/projects/:projectId/embedded-analytics-grants')
	@ProjectScope('project:update')
	async create(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		res.setHeader('Cache-Control', 'no-store');
		const key = this.key(req);
		const input = CreateEmbeddedAnalyticsSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid analytics grant.');
		await this.withAdmission(projectId, 'f23:write', res, async () => undefined);
		try {
			const created = await createEmbeddedAnalyticsTransaction(
				this.coordinator(),
				{ tenantId: projectId, actorId: req.user.id },
				key,
				input.data,
				this.provider.optional(),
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
		res.setHeader('Cache-Control', 'no-store');
		return await this.withAdmission(projectId, 'f23:read', res, async (db) => {
			const repo = new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
				db,
				'nrj8n_report_schedules_f23',
			);
			const configured = this.provider.configured;
			return {
				entries: (await repo.listByTenant(projectId, 50)).map((row) =>
					publicGrant(row, configured),
				),
				limit: 50,
			};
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
		res.setHeader('Cache-Control', 'no-store');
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
			return publicGrant(row, this.provider.configured);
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
		res.setHeader('Cache-Control', 'no-store');
		const idempotencyKey = this.key(req);
		const input = UpdateEmbeddedAnalyticsSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid grant update.');
		await this.withAdmission(projectId, 'f23:write', res, async () => undefined);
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
						...(input.data.status === 'active' ? this.provider.optional() : undefined),
					});
					const updated = await service.update(
						{ tenantId: projectId, actorId: req.user.id },
						grantId,
						input.data,
					);
					if (!updated) throw new NotFoundError('Grant not found.');
					await scheduleAnalyticsRefresh(
						db,
						{ tenantId: projectId, actorId: req.user.id },
						updated,
					);
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: projectId,
						eventKey: 'f23-grant:' + updated.id + ':' + updated.version,
						topic: EMBEDDED_ANALYTICS_EVENT_TYPE,
						payload: {
							grantId: updated.id,
							status: updated.status,
							version: updated.version,
							tokenVersion: updated.payload.tokenVersion,
						},
					});
					return {
						grantId: updated.id,
						status: updated.status,
						version: updated.version,
						embedAvailable: updated.status === 'active' && this.provider.configured,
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
		@Param('grantId') grantId: string,
	) {
		try {
			await this.requireProject(req, projectId, false);
			res.setHeader('Cache-Control', 'no-store');
			if (!grantIdValid(grantId)) throw new NotFoundError('Grant not found.');
			const provider = this.provider.optional();
			if (!provider)
				throw new ServiceUnavailableError(
					'R37 dataset authorization and RSA signing keys must be configured.',
				);
			const input = TokenRequest.parse(req.body),
				principal = { tenantId: projectId, actorId: req.user.id };
			return await this.withAdmission(
				projectId,
				'f23:token:' + principal.actorId,
				res,
				async (db) => {
					const repo = new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
						db,
						'nrj8n_report_schedules_f23',
					);
					const service = new EmbeddedAnalyticsService({
						repo,
						ledger: new PostgresUsageLedgerRepository(db),
						...provider,
					});
					const minted = await service.issueEmbedToken(principal, grantId, input.origin);
					// Do not return a token if the grant changed during the provider authorization.
					const latest = await repo.findById(projectId, grantId);
					await this.requireProject(req, projectId, false);
					if (
						!latest ||
						latest.status !== 'active' ||
						latest.payload.tokenVersion !== minted.payload.ver
					)
						throw new ForbiddenError('Embed grant changed.');
					return {
						token: minted.token,
						expiresAt: minted.expiresAt,
						keyId: provider.keys.keyId,
						origin: minted.payload.origin,
						widgetSlugs: minted.payload.widgets,
					};
				},
			);
		} catch (error) {
			return this.mapError(error);
		}
	}
	private bearer(req: AuthenticatedRequest) {
		const value = req.headers['x-nrj8n-embed-token'],
			count = req.rawHeaders.filter(
				(item, i) => i % 2 === 0 && item.toLowerCase() === 'x-nrj8n-embed-token',
			).length;
		if (typeof value !== 'string' || value.length > 8192 || !value || count !== 1)
			throw new BadRequestError('Exactly one embed token required.');
		return value;
	}
	private origin(req: AuthenticatedRequest, v: string) {
		const normalized = normalizeEmbedOrigin(v);
		const actual = req.headers.origin;
		if (
			actual !== undefined &&
			(typeof actual !== 'string' || normalizeEmbedOrigin(actual) !== normalized)
		)
			throw new ForbiddenError('Embed request origin does not match grant.');
		return normalized;
	}
	@Post('/projects/:projectId/embedded-analytics-grants/:grantId/widget')
	@ProjectScope('project:read')
	async widget(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('grantId') grantId: string,
	) {
		try {
			await this.requireProject(req, projectId, false);
			res.setHeader('Cache-Control', 'no-store');
			res.setHeader('X-Content-Type-Options', 'nosniff');
			if (!grantIdValid(grantId)) throw new NotFoundError('Grant not found.');
			const provider = this.provider.optional();
			if (!provider) throw new ServiceUnavailableError('R37 analytics unavailable.');
			const input = WidgetRequest.parse(req.body),
				origin = this.origin(req, input.origin),
				principal = { tenantId: projectId, actorId: req.user.id };
			const token = this.bearer(req);
			return await this.withAdmission(
				projectId,
				'f23:widget:' + principal.actorId,
				res,
				async (db) => {
					const repo = new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
						db,
						'nrj8n_report_schedules_f23',
					);
					const service = new EmbeddedAnalyticsService({
						repo,
						ledger: new PostgresUsageLedgerRepository(db),
						...provider,
					});
					const verified = await service.verifyToken(token, principal, grantId, origin);
					if (!verified.valid || !verified.payload.widgets.includes(input.widget))
						throw new ForbiddenError('Embed widget is not authorized.');
					const payload = verified.payload;
					const result = await provider.client.render(
						{
							...principal,
							datasetId: payload.dataset,
							dashboardName: payload.did,
							widgetSlugs: [...payload.widgets],
							origins: [origin],
						},
						input.widget,
					);
					const latest = await repo.findById(projectId, grantId);
					await this.requireProject(req, projectId, false);
					if (
						!latest ||
						latest.status !== 'active' ||
						latest.payload.tokenVersion !== payload.ver ||
						payload.exp <= Math.floor(Date.now() / 1000)
					)
						throw new ForbiddenError('Embed grant expired or changed.');
					// Data is a bounded typed series, never remote HTML, script or URL. Gateway timing
					// describes the actual call only, not the deployed widget P95 SLA.
					return {
						grantId,
						widget: input.widget,
						series: result.series,
						gatewayLatencyMs: result.gatewayLatencyMs,
						renderP95Ms: null,
					};
				},
			);
		} catch (error) {
			return this.mapError(error);
		}
	}
	@Post('/projects/:projectId/embedded-analytics-grants/:grantId/verify')
	@ProjectScope('project:read')
	async verify(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('grantId') grantId: string,
	) {
		try {
			await this.requireProject(req, projectId, false);
			res.setHeader('Cache-Control', 'no-store');
			if (!grantIdValid(grantId)) throw new NotFoundError('Grant not found.');
			const provider = this.provider.optional();
			if (!provider) throw new ServiceUnavailableError('R37 analytics unavailable.');
			const input = TokenRequest.parse(req.body),
				origin = this.origin(req, input.origin),
				principal = { tenantId: projectId, actorId: req.user.id };
			return await this.withAdmission(
				projectId,
				'f23:verify:' + principal.actorId,
				res,
				async (db) => {
					const repo = new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
						db,
						'nrj8n_report_schedules_f23',
					);
					const service = new EmbeddedAnalyticsService({
						repo,
						ledger: new PostgresUsageLedgerRepository(db),
						...provider,
					});
					const result = await service.verifyToken(this.bearer(req), principal, grantId, origin),
						latest = await repo.findById(projectId, grantId);
					await this.requireProject(req, projectId, false);
					return {
						valid:
							result.valid &&
							latest?.status === 'active' &&
							latest.payload.tokenVersion === result.payload.ver,
					};
				},
			);
		} catch (error) {
			return this.mapError(error);
		}
	}
}

/** Canonical feature route; retain historical REST paths for existing clients. */
@RootLevelController('/api/v2/nrj8n/r37-embedded-analytics-executive-dashboards')
export class Nrj8nR37AnalyticsController {
	constructor(private readonly legacy: Nrj8nAnalyticsGrantController) {}
	@Post('/:projectId')
	@ProjectScope('project:update')
	async create(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		return await this.legacy.create(req, res, projectId);
	}
	@Get('/:projectId')
	@ProjectScope('project:update')
	async list(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		return await this.legacy.list(req, res, projectId);
	}
	@Get('/:projectId/:grantId')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('grantId') grantId: string,
	) {
		return await this.legacy.read(req, res, projectId, grantId);
	}
	@Patch('/:projectId/:grantId')
	@ProjectScope('project:update')
	async update(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('grantId') grantId: string,
	) {
		return await this.legacy.update(req, res, projectId, grantId);
	}
	@Post('/:projectId/:grantId/token')
	@ProjectScope('project:read')
	async token(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('grantId') grantId: string,
	) {
		return await this.legacy.issueToken(req, res, projectId, grantId);
	}
	@Post('/:projectId/:grantId/widget')
	@ProjectScope('project:read')
	async widget(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('grantId') grantId: string,
	) {
		return await this.legacy.widget(req, res, projectId, grantId);
	}
	@Post('/:projectId/:grantId/verify')
	@ProjectScope('project:read')
	async verify(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('grantId') grantId: string,
	) {
		return await this.legacy.verify(req, res, projectId, grantId);
	}
}
