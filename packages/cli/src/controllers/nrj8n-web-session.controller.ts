import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import { Get, Patch, RootLevelController } from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Response } from 'express';
import { z } from 'zod';
import {
	StandaloneWebService,
	StandaloneWebError,
	UpdateWebSessionSchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	createNrj8nQueryExecutor,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
	type WebRoute,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Query = z.object({ projectId: z.string().min(1).max(160) }).strict();
const Mutation = z
	.object({ idempotencyKey: z.string().min(1).max(255), input: UpdateWebSessionSchema })
	.strict();
@RootLevelController('/api/v2/session')
export class Nrj8nWebSessionController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
	) {}
	private async withSession(
		req: AuthenticatedRequest,
		res: Response,
		work: (
			svc: StandaloneWebService,
			p: { tenantId: string; actorId: string },
			routes: WebRoute[],
		) => Promise<unknown>,
	) {
		const parsed = Query.safeParse(req.query);
		if (!parsed.success) throw new BadRequestError('A single projectId is required.');
		const projectId = parsed.data.projectId;
		for (const [key, value] of Object.entries(req.headers)) {
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === key.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		}
		if (!(await this.projectRepository.existsBy({ id: projectId })))
			throw new NotFoundError('Project not found.');
		if (!(await userHasScopes(req.user, ['project:read'], false, { projectId })))
			throw new ForbiddenError('Project access denied.');
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('Workspace preferences require PostgreSQL.');
		const routes: WebRoute[] = ['/workflows', '/executions', '/credentials']; // native views retain their own resource-level authorization.
		if (await userHasScopes(req.user, ['agent:read'], false, { projectId }))
			routes.push('/ai-agents');
		if (await userHasScopes(req.user, ['workersView:manage'], true, {}))
			routes.push('/admin/queues');
		// Do not hold a pool connection while a service starts a separate
		// mutation transaction or checks native permissions. Concurrent
		// requests (and single-connection deployments) must not starve it.
		const db = createNrj8nQueryExecutor(
			{
				query: async (sql, params, useStructuredResult) => {
					const runner = this.dataSource.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			this.databaseConfig.tablePrefix,
		);
		try {
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 90,
				refillPerSecond: 1.5,
			}).consume(projectId, 'web-session:' + req.user.id);
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Workspace preferences rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new StandaloneWebService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: this.dataSource.options.type,
						createRunner: () => this.dataSource.createQueryRunner(),
						tablePrefix: this.databaseConfig.tablePrefix,
					}),
				),
				{ tenantId: projectId, actorId: req.user.id },
				routes,
			);
		} catch (error) {
			if (error instanceof StandaloneWebError) {
				if (error.statusCode === 403) throw new ForbiddenError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
			if (error instanceof z.ZodError) throw new BadRequestError('Invalid workspace preferences.');
			throw error;
		}
	}
	@Get('/bootstrap')
	async bootstrap(req: AuthenticatedRequest, res: Response): Promise<unknown> {
		return await this.withSession(
			req,
			res,
			async (svc, p, routes) => await svc.bootstrap(p, routes),
		);
	}
	@Patch('/bootstrap')
	async update(req: AuthenticatedRequest, res: Response): Promise<unknown> {
		const i = Mutation.safeParse(req.body);
		if (!i.success) throw new BadRequestError('Invalid workspace preferences.');
		return await this.withSession(
			req,
			res,
			async (svc, p, routes) => await svc.update(p, routes, i.data.idempotencyKey, i.data.input),
		);
	}
}
