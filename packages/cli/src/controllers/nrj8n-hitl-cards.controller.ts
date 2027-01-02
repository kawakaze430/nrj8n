import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	SharedWorkflow,
	type AuthenticatedRequest,
	type EntityManager,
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
	ConfiguredHitlCardAuthority,
	HitlCardCallbackSchema,
	HitlApprovalCardService,
	HitlApprovalCardError,
	CreateHitlApprovalCardSchema,
	UpdateHitlApprovalCardSchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	createNrj8nQueryExecutor,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
	type CardAccess,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
import { Nrj8nF03CardPortFactory } from '@/services/nrj8n-f03-card-port.service';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Key = z.string().min(1).max(255);
type Principal = { tenantId: string; actorId: string };
function key(req: Request) {
	const parsed = Key.safeParse(req.get('Idempotency-Key'));
	if (!parsed.success) throw new BadRequestError('Idempotency-Key required.');
	return parsed.data;
}
@RootLevelController('/api/v2/nrj8n/multi-channel-interactive-hitl-approval-cards')
export class Nrj8nHitlCardsController {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly canonicalFactory: Nrj8nF03CardPortFactory,
	) {}
	private async acl(manager: EntityManager, p: Principal, workflowId: string, phase: CardAccess) {
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!actor ||
			actor.isPending ||
			!(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId })) ||
			!(await manager.existsBy(SharedWorkflow, {
				projectId: p.tenantId,
				workflowId,
				role: 'workflow:owner',
			}))
		)
			return false;
		try {
			return await userHasScopes(
				actor,
				[phase === 'decide' ? 'workflow:read' : 'workflow:update'],
				false,
				{ workflowId },
				manager,
			);
		} catch {
			return false;
		}
	}
	private failure(e: unknown): never {
		if (e instanceof HitlApprovalCardError) {
			if (e.statusCode === 403) throw new ForbiddenError(e.message);
			if (e.statusCode === 404) throw new NotFoundError(e.message);
			if (e.statusCode === 503) throw new ServiceUnavailableError(e.message);
			if (e.statusCode === 400) throw new BadRequestError(e.message);
			throw new ConflictError(e.message);
		}
		// F03 error type is available only when the canonical module is installed.
		if (e instanceof Error && e.name === 'HitlApprovalError' && 'statusCode' in e) {
			if (e.statusCode === 403) throw new ForbiddenError(e.message);
			if (e.statusCode === 404) throw new NotFoundError(e.message);
			if (e.statusCode === 409) throw new ConflictError(e.message);
		}
		if (e instanceof Nrj8nIdempotencyConflict) throw new ConflictError(e.message);
		if (e instanceof z.ZodError || e instanceof TypeError)
			throw new BadRequestError('Invalid interactive card request or evidence.');
		throw e;
	}
	private async service(
		req: Request,
		res: Response,
		p: Principal,
		workflowId: string | undefined,
		work: (service: HitlApprovalCardService, a: ConfiguredHitlCardAuthority) => Promise<unknown>,
		preauth?: (a: ConfiguredHitlCardAuthority) => void,
	) {
		if (
			!Ref.safeParse(p.tenantId).success ||
			!Ref.safeParse(p.actorId).success ||
			(workflowId !== undefined && !Ref.safeParse(workflowId).success)
		)
			throw new BadRequestError('Invalid native card scope.');
		for (const [header, value] of Object.entries(req.headers))
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === header.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		if (!this.source.isInitialized || this.source.options.type !== 'postgres')
			throw new ServiceUnavailableError('Interactive approval cards require PostgreSQL.');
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
		let txRunner: ReturnType<DataSource['createQueryRunner']> | undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.config.tablePrefix,
			createRunner: () => {
				txRunner = source.createQueryRunner();
				return txRunner;
			},
		});
		const canonical = this.canonicalFactory.create(
			async (_db, person, w, approvers) =>
				txRunner?.isTransactionActive === true &&
				person.tenantId === p.tenantId &&
				person.actorId === p.actorId &&
				approvers.length === 1 &&
				approvers[0] === p.actorId &&
				(await this.acl(txRunner.manager, person, w, 'decide')),
		);
		let authority: ConfiguredHitlCardAuthority;
		try {
			authority = new ConfiguredHitlCardAuthority(
				process.env.NRJ8N_F54_AUTHORITY ?? '',
				db,
				canonical,
				(name) => process.env[name],
				async (person, b, phase, transaction) => {
					if (transaction && !txRunner?.isTransactionActive) return false;
					const manager = transaction && txRunner ? txRunner.manager : source.manager;
					return (
						(await this.acl(manager, person, b.workflowId, phase)) &&
						(await this.acl(
							manager,
							{ tenantId: person.tenantId, actorId: b.recipientActorId },
							b.workflowId,
							'decide',
						))
					);
				},
				workflowId,
			);
		} catch {
			throw new ServiceUnavailableError(
				'Signed R22 card and native channel authority not configured.',
			);
		}
		try {
			preauth?.(authority);
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 90,
				refillPerSecond: 2,
			}).consume(p.tenantId, 'f54:' + p.actorId);
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Interactive approval card rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(new HitlApprovalCardService(db, coordinator, authority), authority);
		} catch (e) {
			return this.failure(e);
		}
	}
	@Post('/:projectId/:workflowId/cards')
	@ProjectScope('workflow:update')
	async issue(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		const input = CreateHitlApprovalCardSchema.safeParse(req.body);
		if (!input.success)
			throw new BadRequestError(
				'Only authoritative approval, recipient and channel may be supplied.',
			);
		const p = { tenantId: projectId, actorId: req.user.id },
			requestKey = key(req);
		return await this.service(
			req,
			res,
			p,
			workflowId,
			async (s) => await s.create(p, requestKey, input.data),
		);
	}
	@Post('/:projectId/queue-due')
	@ProjectScope('project:update')
	async due(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, p, undefined, async (s) => await s.queueDueForTenant(p));
	}
	@Post('/:projectId/dispatch')
	@ProjectScope('project:update')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, p, undefined, async (s) => await s.dispatchDelivery(p));
	}
	@Get('/:projectId/:workflowId/web-inbox')
	@ProjectScope('workflow:read')
	async inbox(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		const after = (req.query as Record<string, unknown>).after;
		if (after !== undefined && !Id.safeParse(after).success)
			throw new BadRequestError('Invalid card inbox cursor.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(
			req,
			res,
			p,
			workflowId,
			async (s) => await s.listWebCards(p, typeof after === 'string' ? after : undefined),
		);
	}
	@Get('/:projectId/:workflowId/cards/:cardId/web-review')
	@ProjectScope('workflow:read')
	async webReview(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('cardId') id: string,
	): Promise<unknown> {
		if (!Id.safeParse(id).success) throw new BadRequestError('Invalid card ID.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(
			req,
			res,
			p,
			workflowId,
			async (s) => await s.prepareWebReview(p, id),
		);
	}
	@Post('/:projectId/:workflowId/approvals/:approvalId/web-decision')
	@ProjectScope('workflow:read')
	async webDecision(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('approvalId') id: string,
	): Promise<unknown> {
		const input = UpdateHitlApprovalCardSchema.safeParse(req.body);
		if (!Ref.safeParse(id).success || !input.success)
			throw new BadRequestError('Invalid card action.');
		const p = { tenantId: projectId, actorId: req.user.id },
			requestKey = key(req);
		return await this.service(
			req,
			res,
			p,
			workflowId,
			async (s) => await s.update(p, 'web', requestKey, input.data, id),
		);
	}
	@Post('/bridge/provider-callback', { skipAuth: true, ipRateLimit: true })
	async receiveProviderCallback(req: Request, res: Response): Promise<void> {
		const raw = HitlCardCallbackSchema.safeParse(req.body);
		if (!raw.success) throw new BadRequestError('Invalid signed channel callback.');
		const p = raw.data.body.principal;
		let authenticated: ReturnType<ConfiguredHitlCardAuthority['authenticateCallback']> | undefined;
		const result = await this.service(
			req,
			res,
			p,
			undefined,
			async (s) => {
				if (!authenticated) throw new ForbiddenError('Signed channel identity required.');
				return await s.update(
					authenticated.principal,
					authenticated.channel,
					authenticated.idempotencyKey,
					authenticated.input,
					authenticated.approvalId,
				);
			},
			(a) => {
				authenticated = a.authenticateCallback(raw.data);
			},
		);
		res.status(200).json(result);
	}
}
