import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import { Get, Post, Param, ProjectScope, RootLevelController } from '@n8n/decorators';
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
	ConfiguredPlatformAuthority,
	PlatformIntegrationService,
	PlatformIntegrationError,
	PlatformProtocolError,
	CreatePlatformBindingSchema,
	UpdatePlatformBindingSchema,
	PlatformInvocationSchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	createNrj8nQueryExecutor,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';

const Key = z.string().min(1).max(255),
	Id = z.string().uuid();
const Body = z.discriminatedUnion('action', [
	z
		.object({
			action: z.literal('bootstrap'),
			idempotencyKey: Key,
			input: CreatePlatformBindingSchema,
		})
		.strict(),
	z
		.object({ action: z.literal('invoke'), idempotencyKey: Key, input: PlatformInvocationSchema })
		.strict(),
	z
		.object({
			action: z.literal('detach'),
			idempotencyKey: Key,
			bindingId: Id,
			input: UpdatePlatformBindingSchema,
		})
		.strict(),
]);
@RootLevelController('/api/v2/nrj8n/final-platform-integration-p3-kestrel-agentic-os')
export class Nrj8nPlatformController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
	) {}
	private async service(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		work: (svc: PlatformIntegrationService) => Promise<unknown>,
	) {
		for (const [key, value] of Object.entries(req.headers)) {
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === key.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		}
		if (!(await this.projectRepository.existsBy({ id: projectId })))
			throw new NotFoundError('Project not found.');
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError(
				'Platform binding requires PostgreSQL. Native workspace remains independent.',
			);
		let authority: ConfiguredPlatformAuthority;
		try {
			authority = new ConfiguredPlatformAuthority(
				process.env.NRJ8N_PLATFORM_AUTHORITY ?? '',
				(name) => process.env[name],
				async (p, signal) => {
					if (
						signal.aborted ||
						!this.dataSource.isInitialized ||
						p.tenantId !== projectId ||
						p.workspaceId !== projectId
					)
						return false;
					// Native host/session and actual PostgreSQL readiness, independent of P3.
					const local = this.dataSource.createQueryRunner();
					try {
						await local.connect();
						const result = await createNrj8nQueryExecutor(
							local,
							this.databaseConfig.tablePrefix,
						).query<{ ready: number }>('SELECT 1 AS ready');
						return !signal.aborted && result.rows[0]?.ready === 1;
					} finally {
						await local.release();
					}
				},
			);
		} catch {
			throw new ServiceUnavailableError(
				'Platform trust authority not configured. Native workspace remains independent.',
			);
		}
		const runner = this.dataSource.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, this.databaseConfig.tablePrefix);
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 60,
				refillPerSecond: 1,
			}).consume(projectId, 'platform:api');
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Platform API rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new PlatformIntegrationService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: this.dataSource.options.type,
						createRunner: () => this.dataSource.createQueryRunner(),
						tablePrefix: this.databaseConfig.tablePrefix,
					}),
					authority,
				),
			);
		} catch (error) {
			if (error instanceof PlatformIntegrationError) {
				if (error.statusCode === 403) throw new ForbiddenError(error.message);
				if (error.statusCode === 404) throw new NotFoundError(error.message);
				if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof PlatformProtocolError)
				throw new ForbiddenError('Platform cryptographic evidence or scope invalid.');
			if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
			if (error instanceof z.ZodError)
				throw new BadRequestError('Invalid platform request schema.');
			throw error;
		} finally {
			await runner.release();
		}
	}
	@Get('/:projectId/:bindingId')
	@ProjectScope('project:read')
	async get(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('bindingId') bindingId: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			async (svc) =>
				await svc.getById(
					{ tenantId: projectId, actorId: req.user.id, workspaceId: projectId },
					bindingId,
				),
		);
	}
	@Post('/:projectId')
	@ProjectScope('project:update')
	async post(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const parsed = Body.safeParse(req.body);
		if (!parsed.success) throw new BadRequestError('Invalid platform request schema.');
		const token = req.headers['x-nrj8n-platform-token'];
		if (typeof token !== 'string' || token.length < 1 || token.length > 16384)
			throw new ForbiddenError('Scoped platform access token required.');
		const i = parsed.data,
			p = { tenantId: projectId, actorId: req.user.id, workspaceId: projectId };
		return await this.service(req, res, projectId, async (svc) => {
			switch (i.action) {
				case 'bootstrap':
					return await svc.create(p, i.idempotencyKey, token, i.input);
				case 'invoke':
					return await svc.requestInvocation(p, i.idempotencyKey, token, i.input);
				case 'detach':
					return await svc.detach(p, i.idempotencyKey, token, i.bindingId, i.input);
			}
		});
	}
}
