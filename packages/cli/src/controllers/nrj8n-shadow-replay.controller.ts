import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	ProjectRepository,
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
import type { Request, Response } from 'express';
import { z } from 'zod';
import {
	ConfiguredShadowEvalAuthority,
	ShadowEvalService,
	ShadowEvalError,
	ShadowPromotionEvidenceReadSchema,
	CreateShadowEvalSchema,
	UpdateShadowEvalSchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Key = z.string().min(1).max(255),
	CaseQuery = z
		.object({
			after: z.string().max(160).optional(),
			limit: z.coerce.number().int().min(1).max(100).optional(),
		})
		.strict(),
	Process = z.object({ limit: z.number().int().min(1).max(20).default(10) }).strict();
const Revision = z.string().regex(/^[a-f0-9]{64}$/);
function key(req: AuthenticatedRequest) {
	const value = Key.safeParse(req.get('Idempotency-Key'));
	if (!value.success) throw new BadRequestError('Idempotency-Key is required.');
	return value.data;
}
type Principal = { tenantId: string; actorId: string };
@RootLevelController('/api/v2/nrj8n/shadow-mode-production-replay')
export class Nrj8nShadowReplayController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly sharedWorkflowRepository: SharedWorkflowRepository,
		private readonly projectRepository: ProjectRepository,
		private readonly userRepository: UserRepository,
	) {}
	private async actualAcl(
		p: Principal,
		workflowId: string,
		action: 'create' | 'read' | 'replay' | 'promote' | 'reject',
	) {
		if (!(await this.sharedWorkflowRepository.existsBy({ projectId: p.tenantId, workflowId })))
			return false;
		const user = await this.userRepository.findByIdWithRole(p.actorId);
		if (!user) return false;
		const scope =
			action === 'read'
				? 'workflow:read'
				: action === 'promote'
					? 'workflow:publish'
					: 'workflow:update';
		try {
			return await userHasScopes(user, [scope], false, { workflowId });
		} catch {
			return false;
		}
	}
	private failure(error: unknown): never {
		if (error instanceof ShadowEvalError) {
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			throw new ConflictError(error.message);
		}
		if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
		if (error instanceof z.ZodError)
			throw new BadRequestError('Invalid shadow replay request or provider evidence.');
		throw error;
	}
	private async service(
		req: Request,
		res: Response,
		p: Principal,
		workflowId: string | undefined,
		work: (
			svc: ShadowEvalService,
			p: Principal,
			authority: ConfiguredShadowEvalAuthority,
		) => Promise<unknown>,
		preauth?: (authority: ConfiguredShadowEvalAuthority) => void,
	) {
		for (const [header, value] of Object.entries(req.headers)) {
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === header.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		}
		let authority: ConfiguredShadowEvalAuthority;
		try {
			authority = new ConfiguredShadowEvalAuthority(
				process.env.NRJ8N_F46_AUTHORITY ?? '',
				(name) => process.env[name],
				async (person, w, a) => {
					if (
						person.tenantId !== p.tenantId ||
						(workflowId !== undefined && (person.actorId !== p.actorId || w !== workflowId))
					)
						return false;
					return await this.actualAcl(person, w, a);
				},
			);
		} catch {
			throw new ServiceUnavailableError(
				'Native shadow capture and sandbox authority are not configured.',
			);
		}
		try {
			preauth?.(authority);
		} catch (error) {
			return this.failure(error);
		}
		if (
			!(await this.projectRepository.existsBy({ id: p.tenantId })) ||
			(workflowId !== undefined && !(await this.actualAcl(p, workflowId, 'read')))
		)
			throw new NotFoundError('Workflow not found.');
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native shadow evidence requires PostgreSQL.');
		const source = this.dataSource,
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
			const rate = await new PostgresTenantRateLimiter(db, {
				capacity: 90,
				refillPerSecond: 1.5,
			}).consume(p.tenantId, 'f46:' + p.actorId);
			if (!rate.allowed) {
				res.setHeader('Retry-After', String(rate.retryAfterSeconds));
				throw new TooManyRequestsError('Shadow replay API rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new ShadowEvalService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: source.options.type,
						tablePrefix: this.databaseConfig.tablePrefix,
						createRunner: () => source.createQueryRunner(),
					}),
					authority,
				),
				p,
				authority,
			);
		} catch (error) {
			return this.failure(error);
		}
	}
	private async exact(svc: ShadowEvalService, p: Principal, workflowId: string, id: string) {
		const run = await svc.getById(p, id);
		if (run.workflowId !== workflowId) throw new NotFoundError('Shadow run not found.');
		return run;
	}
	@Post('/:projectId/:workflowId/runs')
	@ProjectScope('workflow:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		const input = CreateShadowEvalSchema.safeParse(req.body);
		if (
			!input.success ||
			input.data.workflowId !== workflowId ||
			!Revision.safeParse(input.data.candidateRevision).success
		)
			throw new BadRequestError('An immutable candidate revision is required.');
		const idempotencyKey = key(req);
		return await this.service(
			req,
			res,
			{ tenantId: projectId, actorId: req.user.id },
			workflowId,
			async (svc, p) => await svc.create(p, idempotencyKey, input.data),
		);
	}
	@Get('/:projectId/:workflowId/runs/:id')
	@ProjectScope('workflow:read')
	async get(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			{ tenantId: projectId, actorId: req.user.id },
			workflowId,
			async (svc, p, authority) => ({
				...(await this.exact(svc, p, workflowId, id)),
				promotionConfigured: !!authority.canonicalPromotion,
			}),
		);
	}
	@Get('/:projectId/:workflowId/runs/:id/cases')
	@ProjectScope('workflow:read')
	async cases(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const query = CaseQuery.safeParse(req.query);
		if (!query.success) throw new BadRequestError('Invalid case page.');
		return await this.service(
			req,
			res,
			{ tenantId: projectId, actorId: req.user.id },
			workflowId,
			async (svc, p) => {
				await this.exact(svc, p, workflowId, id);
				return await svc.listCases(p, id, query.data.after, query.data.limit);
			},
		);
	}
	@Post('/:projectId/:workflowId/runs/:id/process')
	@ProjectScope('workflow:update')
	async process(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const input = Process.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid replay batch.');
		return await this.service(
			req,
			res,
			{ tenantId: projectId, actorId: req.user.id },
			workflowId,
			async (svc, p) => {
				await this.exact(svc, p, workflowId, id);
				return await svc.processBatch(p, id, input.data.limit);
			},
		);
	}
	@Post('/:projectId/:workflowId/runs/:id/finalize')
	@ProjectScope('workflow:update')
	async finalize(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			{ tenantId: projectId, actorId: req.user.id },
			workflowId,
			async (svc, p) => {
				await this.exact(svc, p, workflowId, id);
				return await svc.finalize(p, id);
			},
		);
	}
	@Post('/:projectId/:workflowId/runs/:id/decision')
	@ProjectScope('workflow:update')
	async decision(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const input = UpdateShadowEvalSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid evaluation decision.');
		const idempotencyKey = key(req);
		return await this.service(
			req,
			res,
			{ tenantId: projectId, actorId: req.user.id },
			workflowId,
			async (svc, p) => {
				await this.exact(svc, p, workflowId, id);
				return await svc.update(p, id, idempotencyKey, input.data);
			},
		);
	}

	@Post('/workers/:projectId/promotion')
	@ProjectScope('project:update')
	async promotionWorker(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, p, undefined, async (svc, worker, authority) => {
			if (!(await authority.canPromoteTenant(worker)))
				throw new ForbiddenError('Scoped shadow promotion worker grant required.');
			return await svc.dispatchPromotion(worker);
		});
	}
	@Post('/bridge/evaluation/read', { skipAuth: true, ipRateLimit: true })
	async evidence(req: Request, res: Response): Promise<void> {
		const input = ShadowPromotionEvidenceReadSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid shadow evaluation evidence request.');
		const token = req.get('Authorization')?.match(/^Bearer ([!-~]{32,8192})$/);
		if (!token) throw new ForbiddenError('Scoped F46 evidence credential required.');
		const { principal, scope, request } = input.data;
		const result = await this.service(
			req,
			res,
			principal,
			scope.workflowId,
			async (svc, p, authority) => {
				const measured = await svc.readPromotionEvidence(p, scope.workflowId, request);
				return authority.signEvidence(p, scope, request, measured);
			},
			(authority) =>
				authority.authenticateEvidence(principal, scope.workspaceId, scope.workflowId, token[1]),
		);
		res.status(200).json(result);
	}
}
