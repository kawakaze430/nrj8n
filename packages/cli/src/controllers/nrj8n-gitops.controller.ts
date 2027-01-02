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
import type { Response } from 'express';
import { z } from 'zod';
import {
	ConfiguredGitOpsAuthority,
	GitOpsWorkflowService,
	GitOpsWorkflowError,
	GitOpsArtifactError,
	GitProviderError,
	CreateGitOpsWorkflowSchema,
	UpdateGitOpsWorkflowSchema,
	ImportGitOpsWorkflowSchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Key = z.string().min(1).max(255);
const Create = z.object({ idempotencyKey: Key, input: CreateGitOpsWorkflowSchema }).strict();
const Action = z.discriminatedUnion('action', [
	z
		.object({ action: z.literal('import'), idempotencyKey: Key, input: ImportGitOpsWorkflowSchema })
		.strict(),
	z
		.object({
			action: z.literal('request-promotion'),
			idempotencyKey: Key,
			input: UpdateGitOpsWorkflowSchema,
		})
		.strict(),
]);
@RootLevelController('/api/v2/nrj8n/gitops-workflow-as-code')
export class Nrj8nGitOpsController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly sharedWorkflowRepository: SharedWorkflowRepository,
		private readonly projectRepository: ProjectRepository,
		private readonly userRepository: UserRepository,
	) {}
	private async service(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		workflowId: string | undefined,
		work: (svc: GitOpsWorkflowService, authority: ConfiguredGitOpsAuthority) => Promise<unknown>,
	) {
		for (const [key, value] of Object.entries(req.headers)) {
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === key.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		}
		if (!(await this.projectRepository.existsBy({ id: projectId })))
			throw new NotFoundError('Project not found.');
		if (
			workflowId !== undefined &&
			(!(await this.sharedWorkflowRepository.existsBy({ projectId, workflowId })) ||
				!(await userHasScopes(req.user, ['workflow:read'], false, { workflowId })))
		)
			throw new NotFoundError('Workflow not found.');
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native GitOps evidence requires PostgreSQL.');
		let authority: ConfiguredGitOpsAuthority;
		try {
			authority = new ConfiguredGitOpsAuthority(
				process.env.NRJ8N_GITOPS_AUTHORITY ?? '',
				(name) => process.env[name],
				async (p, s, action) => {
					if (
						p.tenantId !== projectId ||
						s.workspaceId !== projectId ||
						(workflowId !== undefined &&
							(p.actorId !== req.user.id || s.workflowId !== workflowId || action === 'worker'))
					)
						return false;
					if (
						!(await this.sharedWorkflowRepository.existsBy({ projectId, workflowId: s.workflowId }))
					)
						return false;
					const user =
						p.actorId === req.user.id
							? req.user
							: await this.userRepository.findByIdWithRole(p.actorId);
					if (!user) return false;
					try {
						const scope =
							action === 'read'
								? 'workflow:read'
								: action === 'promote'
									? 'workflow:publish'
									: 'workflow:update';
						return await userHasScopes(user, [scope], false, { workflowId: s.workflowId });
					} catch {
						return false;
					}
				},
			);
		} catch {
			throw new ServiceUnavailableError('Native GitOps authority is not configured.');
		}
		const source = this.dataSource;
		// Never reserve a read connection while the coordinator opens its own transaction.
		const db = createNrj8nQueryExecutor(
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
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 120,
				refillPerSecond: 2,
			}).consume(projectId, 'gitops:api');
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('GitOps API rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new GitOpsWorkflowService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: this.dataSource.options.type,
						createRunner: () => this.dataSource.createQueryRunner(),
						tablePrefix: this.databaseConfig.tablePrefix,
					}),
					authority,
				),
				authority,
			);
		} catch (error) {
			if (error instanceof GitOpsWorkflowError) {
				if (error.statusCode === 404) throw new NotFoundError(error.message);
				if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
				if (error.statusCode === 403) throw new ForbiddenError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof GitProviderError) {
				if (error.code === 'GIT_PROVIDER_UNAVAILABLE')
					throw new ServiceUnavailableError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
			if (error instanceof z.ZodError || error instanceof GitOpsArtifactError)
				throw new BadRequestError('Invalid GitOps artifact or request.');
			throw error;
		}
	}
	@Post('/workers/:projectId/dispatch/:kind')
	@ProjectScope('project:update')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('kind') kind: string,
	): Promise<unknown> {
		if (kind !== 'preview' && kind !== 'promotion')
			throw new BadRequestError('Invalid GitOps worker topic.');
		const worker = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, projectId, undefined, async (svc, authority) => {
			if (!(await authority.canWork(worker)))
				throw new ForbiddenError('Scoped GitOps worker grant required.');
			return kind === 'preview' ? await svc.previewNext(worker) : await svc.promotionNext(worker);
		});
	}
	@Get('/:projectId/:workflowId/:previewId')
	@ProjectScope('workflow:read')
	async preview(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('previewId') previewId: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (svc) => await svc.getById({ tenantId: projectId, actorId: req.user.id }, previewId),
		);
	}
	@Get('/:projectId/:workflowId/:previewId/diff')
	@ProjectScope('workflow:read')
	async diff(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('previewId') previewId: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (svc) => await svc.readDiff({ tenantId: projectId, actorId: req.user.id }, previewId),
		);
	}
	@Post('/:projectId/:workflowId')
	@ProjectScope('workflow:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		const p = Create.safeParse(req.body);
		if (
			!p.success ||
			p.data.input.workspaceId !== projectId ||
			p.data.input.workflowId !== workflowId
		)
			throw new BadRequestError('Invalid GitOps preview scope.');
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (svc) =>
				await svc.create(
					{ tenantId: projectId, actorId: req.user.id },
					p.data.idempotencyKey,
					p.data.input,
				),
		);
	}
	@Post('/:projectId/:workflowId/:previewId')
	@ProjectScope('workflow:update')
	async action(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('previewId') previewId: string,
	): Promise<unknown> {
		const p = Action.safeParse(req.body);
		if (!p.success) throw new BadRequestError('Invalid GitOps action.');
		return await this.service(req, res, projectId, workflowId, async (svc) => {
			const actor = { tenantId: projectId, actorId: req.user.id };
			return p.data.action === 'import'
				? await svc.importFromPreview(actor, p.data.idempotencyKey, previewId, p.data.input)
				: await svc.requestPromotion(actor, p.data.idempotencyKey, previewId, p.data.input);
		});
	}
}
