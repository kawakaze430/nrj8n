import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	SharedWorkflowRepository,
	WorkflowRepository,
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
	ConfiguredSandboxAuthority,
	CodeSandboxService,
	CodeSandboxError,
	SandboxProtocolError,
	CreateCodeSandboxSchema,
	UpdateCodeSandboxSchema,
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
const Input = CreateCodeSandboxSchema.omit({ workspaceId: true, workflowRef: true });
type Principal = { tenantId: string; actorId: string };
type Scope = { workspaceId: string; workflowRef: string; nodeRef: string; profileRef: string };
type Access = 'create' | 'read' | 'terminate' | 'worker';
function key(req: AuthenticatedRequest) {
	const result = Key.safeParse(req.get('Idempotency-Key'));
	if (!result.success) throw new BadRequestError('Idempotency-Key required.');
	return result.data;
}
@RootLevelController('/api/v2/nrj8n/isolated-code-sandboxes')
export class Nrj8nCodeSandboxesController {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly shared: SharedWorkflowRepository,
		private readonly workflows: WorkflowRepository,
		private readonly users: UserRepository,
	) {}
	private async acl(p: Principal, s: Scope, action: Access) {
		if (
			s.workspaceId !== p.tenantId ||
			!(await this.shared.existsBy({ projectId: p.tenantId, workflowId: s.workflowRef }))
		)
			return false;
		const user = await this.users.findByIdWithRole(p.actorId);
		if (!user) return false;
		try {
			if (
				!(await userHasScopes(
					user,
					[
						action === 'read'
							? 'workflow:read'
							: action === 'terminate'
								? 'workflow:update'
								: 'workflow:execute',
					],
					false,
					{ workflowId: s.workflowRef },
				))
			)
				return false;
			if (action === 'read' || action === 'terminate') return true;
			const workflow = await this.workflows.findOne({
				where: { id: s.workflowRef },
				select: { id: true, nodes: true },
			});
			return (
				workflow?.nodes.some(
					(node) => node.id === s.nodeRef && node.type === 'n8n-nodes-base.code',
				) === true
			);
		} catch {
			return false;
		}
	}
	private failure(e: unknown): never {
		if (e instanceof CodeSandboxError) {
			if (e.statusCode === 403) throw new ForbiddenError(e.message);
			if (e.statusCode === 404) throw new NotFoundError(e.message);
			if (e.statusCode === 503) throw new ServiceUnavailableError(e.message);
			if (e.statusCode === 400) throw new BadRequestError(e.message);
			throw new ConflictError(e.message);
		}
		if (e instanceof Nrj8nIdempotencyConflict || e instanceof SandboxProtocolError)
			throw new ConflictError(e.message);
		if (e instanceof z.ZodError || e instanceof TypeError)
			throw new BadRequestError('Invalid isolated sandbox request or evidence.');
		throw e;
	}
	private async service(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		workflowId: string | undefined,
		work: (service: CodeSandboxService, p: Principal) => Promise<unknown>,
	) {
		if (
			!Ref.safeParse(projectId).success ||
			(workflowId !== undefined && !Ref.safeParse(workflowId).success)
		)
			throw new BadRequestError('Invalid sandbox scope.');
		for (const [header, value] of Object.entries(req.headers))
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === header.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!this.source.isInitialized || this.source.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native sandbox requires PostgreSQL.');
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
				this.config.tablePrefix,
			);
		let authority: ConfiguredSandboxAuthority;
		try {
			authority = new ConfiguredSandboxAuthority(
				process.env.NRJ8N_F45_AUTHORITY ?? '',
				db,
				(name) => process.env[name],
				async (person, s, action) => await this.acl(person, s, action),
				workflowId,
			);
		} catch {
			throw new ServiceUnavailableError('Pinned native sandbox authority not configured.');
		}
		try {
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 60,
				refillPerSecond: 1,
			}).consume(projectId, 'f45:' + p.actorId);
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Sandbox request rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new CodeSandboxService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: source.options.type,
						tablePrefix: this.config.tablePrefix,
						createRunner: () => source.createQueryRunner(),
					}),
					authority,
				),
				p,
			);
		} catch (e) {
			return this.failure(e);
		}
	}
	@Post('/:projectId/:workflowId/runs')
	@ProjectScope('workflow:execute')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		const input = Input.safeParse(req.body);
		if (!input.success)
			throw new BadRequestError('Only immutable profile and input references may be supplied.');
		const requestKey = key(req);
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (s, p) =>
				await s.create(p, requestKey, {
					...input.data,
					workspaceId: projectId,
					workflowRef: workflowId,
				}),
		);
	}
	@Get('/:projectId/:workflowId/runs/:runId')
	@ProjectScope('workflow:read')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('runId') id: string,
	): Promise<unknown> {
		if (!Id.safeParse(id).success) throw new BadRequestError('Invalid sandbox run ID.');
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (s, p) => await s.getById(p, id),
		);
	}
	@Post('/:projectId/:workflowId/runs/:runId/terminate')
	@ProjectScope('workflow:update')
	async terminate(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('runId') id: string,
	): Promise<unknown> {
		const input = UpdateCodeSandboxSchema.safeParse(req.body);
		if (!Id.safeParse(id).success || !input.success)
			throw new BadRequestError('Invalid termination request.');
		const requestKey = key(req);
		return await this.service(
			req,
			res,
			projectId,
			workflowId,
			async (s, p) => await s.update(p, id, requestKey, input.data),
		);
	}
	@Post('/:projectId/dispatch')
	@ProjectScope('project:update')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			undefined,
			async (s, p) => await s.executeNext(p),
		);
	}
}
