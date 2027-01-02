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
	ConfiguredTopologyAdvisorAuthority,
	TopologyAdvisorService,
	TopologyAdvisorError,
	TopologyEvidenceError,
	CreateTopologyAdvisorSchema,
	UpdateTopologyAdvisorSchema,
	CreateTopologyScheduleSchema,
	UpdateTopologyScheduleSchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	createNrj8nQueryExecutor,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Key = z.string().min(1).max(255);
const Create = z.object({ idempotencyKey: Key, input: CreateTopologyAdvisorSchema }).strict();
const Update = z.object({ idempotencyKey: Key, input: UpdateTopologyAdvisorSchema }).strict();
const Schedule = z.object({ idempotencyKey: Key, input: CreateTopologyScheduleSchema }).strict();
const ScheduleUpdate = z
	.object({ idempotencyKey: Key, input: UpdateTopologyScheduleSchema })
	.strict();
@RootLevelController('/api/v2/nrj8n/topology-advisor')
export class Nrj8nTopologyAdvisorController {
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
		work: (
			svc: TopologyAdvisorService,
			authority: ConfiguredTopologyAdvisorAuthority,
		) => Promise<unknown>,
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
			throw new ServiceUnavailableError('Topology evidence requires PostgreSQL.');
		let authority: ConfiguredTopologyAdvisorAuthority;
		try {
			authority = new ConfiguredTopologyAdvisorAuthority(
				process.env.NRJ8N_TOPOLOGY_AUTHORITY ?? '',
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
						return await userHasScopes(
							user,
							[action === 'read' ? 'workflow:read' : 'workflow:update'],
							false,
							{ workflowId: s.workflowId },
						);
					} catch {
						return false;
					}
				},
			);
		} catch {
			throw new ServiceUnavailableError('Native topology authority is not configured.');
		}
		const source = this.dataSource;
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
			const rate = await new PostgresTenantRateLimiter(db, {
				capacity: 120,
				refillPerSecond: 2,
			}).consume(projectId, 'f78:' + req.user.id);
			if (!rate.allowed) {
				res.setHeader('Retry-After', String(rate.retryAfterSeconds));
				throw new TooManyRequestsError('Topology request rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new TopologyAdvisorService(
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
			if (error instanceof TopologyAdvisorError) {
				if (error.statusCode === 403) throw new ForbiddenError(error.message);
				if (error.statusCode === 429) throw new TooManyRequestsError(error.message);
				if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof TopologyEvidenceError || error instanceof Nrj8nIdempotencyConflict)
				throw new ConflictError(error.message);
			if (error instanceof z.ZodError)
				throw new BadRequestError('Invalid topology evidence or request.');
			throw error;
		}
	}
	@Post('/workers/:projectId/dispatch/:kind')
	@ProjectScope('project:update')
	async worker(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('kind') kind: string,
	): Promise<unknown> {
		if (kind !== 'advance' && kind !== 'due')
			throw new BadRequestError('Invalid topology worker topic.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, projectId, undefined, async (svc, authority) => {
			if (!(await authority.canWork(p)))
				throw new ForbiddenError('Scoped topology worker grant required.');
			return kind === 'advance' ? await svc.advanceNext(p) : await svc.runDue(p);
		});
	}
	@Get('/:projectId/:workflowId')
	@ProjectScope('workflow:read')
	async list(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (svc) =>
				await svc.list({ tenantId: projectId, actorId: req.user.id }, projectId, workflowId),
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
			throw new BadRequestError('Invalid topology workflow scope.');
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
	@Get('/:projectId/:workflowId/schedules')
	@ProjectScope('workflow:read')
	async listSchedules(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (svc) =>
				await svc.listSchedules(
					{ tenantId: projectId, actorId: req.user.id },
					projectId,
					workflowId,
				),
		);
	}
	@Post('/:projectId/:workflowId/schedules')
	@ProjectScope('workflow:update')
	async createSchedule(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		const p = Schedule.safeParse(req.body);
		if (
			!p.success ||
			p.data.input.workspaceId !== projectId ||
			p.data.input.workflowId !== workflowId
		)
			throw new BadRequestError('Invalid topology schedule scope.');
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (svc) =>
				await svc.createSchedule(
					{ tenantId: projectId, actorId: req.user.id },
					p.data.idempotencyKey,
					p.data.input,
				),
		);
	}
	@Post('/:projectId/:workflowId/schedules/:id')
	@ProjectScope('workflow:update')
	async updateSchedule(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const p = ScheduleUpdate.safeParse(req.body);
		if (!p.success) throw new BadRequestError('Invalid topology schedule operation.');
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (svc) =>
				await svc.updateSchedule(
					{ tenantId: projectId, actorId: req.user.id },
					p.data.idempotencyKey,
					id,
					p.data.input,
				),
		);
	}
	@Get('/:projectId/:workflowId/:id')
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
			projectId,
			workflowId,
			async (svc) => await svc.getById({ tenantId: projectId, actorId: req.user.id }, id),
		);
	}
	@Post('/:projectId/:workflowId/:id')
	@ProjectScope('workflow:update')
	async reject(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const p = Update.safeParse(req.body);
		if (!p.success)
			throw new BadRequestError(
				'Only local proposal rejection is supported. Review and merge in canonical GitOps.',
			);
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (svc) =>
				await svc.update(
					{ tenantId: projectId, actorId: req.user.id },
					p.data.idempotencyKey,
					id,
					p.data.input,
				),
		);
	}
}
