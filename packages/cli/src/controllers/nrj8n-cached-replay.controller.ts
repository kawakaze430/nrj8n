import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	SharedWorkflowRepository,
	UserRepository,
	type AuthenticatedRequest,
} from '@n8n/db';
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
	ConfiguredReplayAuthority,
	LlmReplayService,
	LlmReplayError,
	CreateLlmReplaySchema,
	UpdateLlmReplaySchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	createNrj8nQueryExecutor,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Key = z.string().min(1).max(255);
const Capture = CreateLlmReplaySchema.omit({ executionId: true });
const Revision = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
function key(req: AuthenticatedRequest) {
	const parsed = Key.safeParse(req.get('Idempotency-Key'));
	if (!parsed.success) throw new BadRequestError('Idempotency-Key is required.');
	return parsed.data;
}
@RootLevelController('/api/v2/nrj8n/cached-llm-replay')
export class Nrj8nCachedReplayController {
	constructor(
		private readonly source: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly sharedWorkflowRepository: SharedWorkflowRepository,
		private readonly userRepository: UserRepository,
	) {}
	private async actualAcl(
		p: { tenantId: string; actorId: string },
		workflowId: string,
		action: 'capture' | 'read' | 'fork',
	) {
		if (!(await this.sharedWorkflowRepository.existsBy({ projectId: p.tenantId, workflowId })))
			return false;
		const user = await this.userRepository.findByIdWithRole(p.actorId);
		if (!user) return false;
		try {
			return await userHasScopes(
				user,
				[action === 'read' ? 'workflow:read' : 'workflow:update'],
				false,
				{ workflowId },
			);
		} catch {
			return false;
		}
	}
	private failure(error: unknown): never {
		if (error instanceof LlmReplayError) {
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			throw new ConflictError(error.message);
		}
		if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
		if (error instanceof z.ZodError || error instanceof TypeError)
			throw new BadRequestError('Invalid cached replay request.');
		throw error;
	}
	private async service(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		workflowId: string,
		executionId: string,
		action: 'capture' | 'read' | 'fork',
		work: (service: LlmReplayService, p: { tenantId: string; actorId: string }) => Promise<unknown>,
	) {
		if (
			!Ref.safeParse(projectId).success ||
			!Ref.safeParse(workflowId).success ||
			!Ref.safeParse(executionId).success
		)
			throw new BadRequestError('Invalid replay scope.');
		for (const [header, value] of Object.entries(req.headers))
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === header.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.actualAcl(p, workflowId, action)))
			throw new ForbiddenError('Native workflow access denied.');
		let authority: ConfiguredReplayAuthority;
		try {
			authority = new ConfiguredReplayAuthority(
				process.env.NRJ8N_F42_AUTHORITY ?? '',
				workflowId,
				executionId,
				(name) => process.env[name],
				async (person, w, a) => await this.actualAcl(person, w, a),
			);
		} catch {
			throw new ServiceUnavailableError('F41 journal and R38 trace authority not configured.');
		}
		if (!this.source.isInitialized || this.source.options.type !== 'postgres')
			throw new ServiceUnavailableError('Cached replay requires PostgreSQL.');
		const source = this.source,
			db = createNrj8nQueryExecutor(
				{
					async query(sql, params) {
						const runner = source.createQueryRunner();
						try {
							return await runner.query(sql, params, true);
						} finally {
							await runner.release();
						}
					},
				},
				this.databaseConfig.tablePrefix,
			);
		try {
			if (!(await authority.authorize(p, executionId, action)))
				throw new ForbiddenError('Scoped replay grant required.');
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 60,
				refillPerSecond: 1,
			}).consume(projectId, 'f42:' + p.actorId);
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Cached replay rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new LlmReplayService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: source.options.type,
						tablePrefix: this.databaseConfig.tablePrefix,
						createRunner: () => source.createQueryRunner(),
					}),
					authority,
				),
				p,
			);
		} catch (error) {
			return this.failure(error);
		}
	}
	@Post('/:projectId/:workflowId/:executionId/snapshots')
	@ProjectScope('workflow:update')
	async capture(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('executionId') executionId: string,
	): Promise<unknown> {
		const input = Capture.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Only a replay starting step may be supplied.');
		const requestKey = key(req);
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			executionId,
			'capture',
			async (s, p) => await s.create(p, requestKey, { ...input.data, executionId }),
		);
	}
	@Get('/:projectId/:workflowId/:executionId/snapshots/:snapshotId')
	@ProjectScope('workflow:read')
	async timeline(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('executionId') executionId: string,
		@Param('snapshotId') id: string,
	): Promise<unknown> {
		if (!Id.safeParse(id).success) throw new BadRequestError('Invalid snapshot ID.');
		const version = (req.query as Record<string, unknown>).version;
		if (
			version !== undefined &&
			(typeof version !== 'string' || !/^[1-9][0-9]{0,14}$/.test(version))
		)
			throw new BadRequestError('Invalid replay revision.');
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			executionId,
			'read',
			async (s, p) => await s.timeline(p, id, version === undefined ? undefined : Number(version)),
		);
	}
	@Post('/:projectId/:workflowId/:executionId/snapshots/:snapshotId/forks')
	@ProjectScope('workflow:update')
	async fork(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('executionId') executionId: string,
		@Param('snapshotId') id: string,
	): Promise<unknown> {
		const input = UpdateLlmReplaySchema.safeParse(req.body);
		if (!Id.safeParse(id).success || !input.success)
			throw new BadRequestError('Invalid replay fork.');
		const requestKey = key(req);
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			executionId,
			'fork',
			async (s, p) => await s.update(p, id, requestKey, input.data),
		);
	}
	@Post('/:projectId/:workflowId/:executionId/snapshots/:snapshotId/verify')
	@ProjectScope('workflow:read')
	async verify(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('executionId') executionId: string,
		@Param('snapshotId') id: string,
	): Promise<unknown> {
		const input = z.object({ version: Revision }).strict().safeParse(req.body);
		if (!Id.safeParse(id).success || !input.success)
			throw new BadRequestError('Invalid replay revision.');
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			executionId,
			'read',
			async (s, p) => await s.verifyRecorded(p, id, input.data.version),
		);
	}
}
