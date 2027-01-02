import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	SharedWorkflow,
	SharedWorkflowRepository,
	type AuthenticatedRequest,
	type EntityManager,
} from '@n8n/db';
import { Get, Post, Param, ProjectScope, RootLevelController, OnShutdown } from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Request, Response } from 'express';
import { setTimeout as sleep } from 'node:timers/promises';
import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
	ConfiguredF05NativeAuthority,
	InstanceSettings,
	NativeF05BridgeService,
	F05BridgeReadSchema,
	F05BridgeStatusSchema,
	F05BridgeExportSchema,
	F05BridgePromotionSchema,
	F05BridgeImportSchema,
	CreateGitOpsVersionSchema,
	UpdateGitOpsVersionSchema,
	GitOpsVersioningError,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	SPOOFABLE_IDENTITY_HEADERS,
	type F05BridgeScope,
	type F05NativeAction,
	type GitOpsPrincipal,
	type GitOpsEnvironment,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Key = z.string().min(1).max(255);
function rejectSpoofed(req: Request) {
	for (const [key, value] of Object.entries(req.headers)) {
		if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === key.toLowerCase()))
			throw new ForbiddenError('Spoofed identity headers are forbidden.');
	}
}
function requestKey(req: Request) {
	const parsed = Key.safeParse(req.get('Idempotency-Key'));
	if (!parsed.success) throw new BadRequestError('Idempotency-Key is required.');
	return parsed.data;
}
function bridgeToken(req: Request) {
	const m = req.get('Authorization')?.match(/^Bearer ([!-~]{32,8192})$/);
	if (!m) throw new ForbiddenError('Scoped native GitOps bridge credential required.');
	return m[1];
}
@RootLevelController('/api/v2/nrj8n/gitops-workflow-versioning')
export class Nrj8nGitOpsVersioningController {
	private workerTimer: ReturnType<typeof setTimeout> | undefined;
	private workerStopped = true;
	private lastWorkerWarning = 0;
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly sharedWorkflowRepository: SharedWorkflowRepository,
		private readonly instanceSettings: InstanceSettings,
		private readonly logger: Logger,
	) {}
	private async actualAcl(
		p: GitOpsPrincipal,
		s: F05BridgeScope,
		action: F05NativeAction,
		environment?: GitOpsEnvironment,
		manager?: EntityManager,
	) {
		if (p.tenantId !== s.workspaceId) return false;
		const relationship = { projectId: s.workspaceId, workflowId: s.workflowId };
		const exists = manager
			? await manager.existsBy(SharedWorkflow, relationship)
			: await this.sharedWorkflowRepository.existsBy(relationship);
		if (!exists) return false;
		const user = await (manager ?? this.dataSource.manager).findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (!user || user.isPending) return false;
		try {
			const scope =
				action === 'read' || action === 'export'
					? 'workflow:read'
					: action === 'review' ||
							(action === 'deploy' && environment === 'production') ||
							(action === 'promote' && environment === 'production') ||
							(action === 'rollback' && environment === 'production')
						? 'workflow:publish'
						: 'workflow:update';
			return await userHasScopes(user, [scope], false, { workflowId: s.workflowId }, manager);
		} catch {
			return false;
		}
	}
	private async service(
		res: Response | undefined,
		work: (
			svc: NativeF05BridgeService,
			authority: ConfiguredF05NativeAuthority,
			db: ReturnType<typeof createNrj8nQueryExecutor>,
		) => Promise<unknown>,
		active: () => boolean = () => true,
	) {
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native GitOps revision evidence requires PostgreSQL.');
		let txRunner: ReturnType<DataSource['createQueryRunner']> | undefined;
		let authority: ConfiguredF05NativeAuthority;
		try {
			authority = new ConfiguredF05NativeAuthority(
				process.env.NRJ8N_F05_AUTHORITY ?? '',
				(name) => process.env[name],
				async (p, s, a, e) =>
					active() &&
					(await this.actualAcl(
						p,
						s,
						a,
						e,
						txRunner?.isTransactionActive ? txRunner.manager : undefined,
					)),
			);
		} catch {
			throw new ServiceUnavailableError('Native GitOps revision authority is not configured.');
		}
		const dataSource = this.dataSource;
		// Read and release before starting the separate canonical transaction.
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params) {
					const runner = dataSource.createQueryRunner();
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
			res?.setHeader('Cache-Control', 'no-store');
			return await work(
				new NativeF05BridgeService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: this.dataSource.options.type,
						createRunner: () => {
							txRunner = this.dataSource.createQueryRunner();
							return txRunner;
						},
						tablePrefix: this.databaseConfig.tablePrefix,
					}),
					authority.encryptionKey,
					authority.revisionKey,
					authority.bridgeKey,
					authority,
				),
				authority,
				db,
			);
		} catch (error) {
			if (error instanceof GitOpsVersioningError) {
				if (error.statusCode === 404) throw new NotFoundError(error.message);
				if (error.statusCode === 403) throw new ForbiddenError(error.message);
				if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
				if (error.statusCode === 400) throw new BadRequestError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
			if (error instanceof z.ZodError)
				throw new BadRequestError('Invalid canonical GitOps request.');
			throw error;
		}
	}
	private async native(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		workflowId: string,
		work: (svc: NativeF05BridgeService, p: GitOpsPrincipal, s: F05BridgeScope) => Promise<unknown>,
	) {
		rejectSpoofed(req);
		const p = { tenantId: projectId, actorId: req.user.id },
			s = { workspaceId: projectId, workflowId };
		if (!(await this.actualAcl(p, s, 'read'))) throw new NotFoundError('Workflow not found.');
		return await this.service(res, async (svc, _authority, db) => {
			const limiter = await new PostgresTenantRateLimiter(db, {
				capacity: 120,
				refillPerSecond: 2,
			}).consume(projectId, 'f05:native');
			if (!limiter.allowed) {
				res.setHeader('Retry-After', String(limiter.retryAfterSeconds));
				throw new TooManyRequestsError('GitOps request rate exceeded.');
			}
			return await work(svc, p, s);
		});
	}
	private async bridge(
		req: Request,
		res: Response,
		p: GitOpsPrincipal,
		s: F05BridgeScope,
		work: (svc: NativeF05BridgeService) => Promise<unknown>,
	): Promise<void> {
		rejectSpoofed(req);
		const token = bridgeToken(req);
		const result = await this.service(res, async (svc, a, db) => {
			a.authenticateBridge(p, s, token);
			const limiter = await new PostgresTenantRateLimiter(db, {
				capacity: 120,
				refillPerSecond: 2,
			}).consume(p.tenantId, 'f05:bridge');
			if (!limiter.allowed) {
				res.setHeader('Retry-After', String(limiter.retryAfterSeconds));
				throw new TooManyRequestsError('GitOps bridge rate exceeded.');
			}
			return await work(svc);
		});
		// F53 canonical client expects the exact signed wire object, not the
		// normal host {data: ...} wrapper. The controller owns the response.
		res.status(200).json(result);
	}
	private workerActive() {
		return this.instanceSettings.isLeader && process.env.NRJ8N_F05_AUTO_DISPATCH === 'true';
	}

	/** Internal leader entrypoint; deliberately not a route. Uses precisely the
	 * same canonical worker, current native ACL, signed policy and CAS receipt. */
	async runConfiguredWorkers(continueRun: () => boolean = () => true) {
		const active = () => this.workerActive() && continueRun();
		if (!active()) return 0;
		let attempts = 0;
		await this.service(
			undefined,
			async (svc, authority, db) => {
				for (const p of authority.configuredWorkers()) {
					if (!active()) break;
					try {
						if (!(await authority.canDispatchTenant(p))) continue;
						const rate = await new PostgresTenantRateLimiter(db, {
							capacity: 60,
							refillPerSecond: 1,
						}).consume(p.tenantId, 'f05:worker:' + p.actorId);
						if (!rate.allowed || !active()) continue;
						attempts += 1;
						await svc.dispatch(p);
					} catch {
						this.warnWorkerHeld();
					}
				}
			},
			active,
		);
		return attempts;
	}

	startConfiguredWorker() {
		if (
			!this.workerStopped ||
			process.env.NRJ8N_F05_AUTO_DISPATCH !== 'true' ||
			!this.dataSource.isInitialized ||
			this.dataSource.options.type !== 'postgres'
		)
			return;
		this.workerStopped = false;
		this.scheduleWorker(1000);
	}

	@OnShutdown()
	stopConfiguredWorker() {
		this.workerStopped = true;
		if (this.workerTimer !== undefined) clearTimeout(this.workerTimer);
		this.workerTimer = undefined;
	}

	private scheduleWorker(delay: number) {
		if (this.workerStopped) return;
		this.workerTimer = setTimeout(() => {
			void this.tickWorker();
		}, delay);
		this.workerTimer.unref();
	}

	private warnWorkerHeld() {
		const now = Date.now();
		if (now - this.lastWorkerWarning >= 60000) {
			this.lastWorkerWarning = now;
			this.logger.warn(
				'NRJ8N GitOps promotion worker held; inspect canonical intent and authority.',
			);
		}
	}

	private async tickWorker() {
		try {
			await this.runConfiguredWorkers(() => !this.workerStopped);
		} catch {
			this.warnWorkerHeld();
		} finally {
			this.scheduleWorker(5000);
		}
	}

	@Post('/workers/:projectId/dispatch')
	@ProjectScope('project:update')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		rejectSpoofed(req);
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(res, async (svc, authority, db) => {
			if (!(await authority.canDispatchTenant(p)))
				throw new ForbiddenError('Scoped native GitOps deployment worker grant required.');
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 60,
				refillPerSecond: 1,
			}).consume(projectId, 'f05:worker:' + p.actorId);
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('GitOps deployment worker rate exceeded.');
			}
			return await svc.dispatch(p);
		});
	}
	@Post('/bridge/revision/read', { skipAuth: true, ipRateLimit: true })
	async bridgeRead(req: Request, res: Response): Promise<void> {
		const i = F05BridgeReadSchema.safeParse(req.body);
		if (!i.success) throw new BadRequestError('Invalid canonical revision read.');
		await this.bridge(
			req,
			res,
			i.data.principal,
			i.data.scope,
			async (svc) => await svc.revisionRead(i.data),
		);
	}
	@Post('/bridge/revision/metadata', { skipAuth: true, ipRateLimit: true })
	async bridgeMetadata(req: Request, res: Response): Promise<void> {
		const i = F05BridgeReadSchema.safeParse(req.body);
		if (!i.success) throw new BadRequestError('Invalid canonical revision metadata request.');
		await this.bridge(
			req,
			res,
			i.data.principal,
			i.data.scope,
			async (svc) => await svc.revisionMetadataBridge(i.data),
		);
	}
	@Post('/bridge/promotion/status', { skipAuth: true, ipRateLimit: true })
	async bridgeStatus(req: Request, res: Response): Promise<void> {
		const i = F05BridgeStatusSchema.safeParse(req.body);
		if (!i.success) throw new BadRequestError('Invalid canonical promotion status request.');
		await this.bridge(
			req,
			res,
			i.data.principal,
			i.data.scope,
			async (svc) => await svc.promotionStatusBridge(i.data),
		);
	}
	@Post('/bridge/export/authorize', { skipAuth: true, ipRateLimit: true })
	async bridgeExport(req: Request, res: Response): Promise<void> {
		const i = F05BridgeExportSchema.safeParse(req.body);
		if (!i.success) throw new BadRequestError('Invalid canonical export request.');
		await this.bridge(
			req,
			res,
			i.data.principal,
			i.data.scope,
			async (svc) => await svc.exportAuthorize(i.data),
		);
	}
	@Post('/bridge/promotion/queue', { skipAuth: true, ipRateLimit: true })
	async bridgePromotion(req: Request, res: Response): Promise<void> {
		const i = F05BridgePromotionSchema.safeParse(req.body);
		if (!i.success) throw new BadRequestError('Invalid canonical promotion request.');
		await this.bridge(
			req,
			res,
			i.data.principal,
			i.data.scope,
			async (svc) => await svc.promotionQueue(i.data),
		);
	}
	@Post('/bridge/revision/import', { skipAuth: true, ipRateLimit: true })
	async bridgeImport(req: Request, res: Response): Promise<void> {
		const i = F05BridgeImportSchema.safeParse(req.body);
		if (!i.success) throw new BadRequestError('Invalid canonical import request.');
		await this.bridge(
			req,
			res,
			i.data.principal,
			i.data.scope,
			async (svc) => await svc.revisionImport(i.data),
		);
	}
	@Get('/:projectId/:workflowId')
	@ProjectScope('workflow:read')
	async list(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		return await this.native(
			req,
			res,
			projectId,
			workflowId,
			async (svc, p, s) => await svc.list(p, s),
		);
	}
	@Post('/:projectId/:workflowId/revisions')
	@ProjectScope('workflow:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		const i = CreateGitOpsVersionSchema.safeParse(req.body);
		if (!i.success || i.data.workflowId !== workflowId)
			throw new BadRequestError('Invalid canonical workflow revision.');
		const key = requestKey(req);
		return await this.native(
			req,
			res,
			projectId,
			workflowId,
			async (svc, p, s) => await svc.createRevision(p, s, key, i.data),
		);
	}
	@Get('/:projectId/:workflowId/revisions/:digest')
	@ProjectScope('workflow:read')
	async revision(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('digest') digest: string,
	): Promise<unknown> {
		return await this.native(
			req,
			res,
			projectId,
			workflowId,
			async (svc, p, s) => await svc.readMetadata(p, s, digest),
		);
	}
	@Post('/:projectId/:workflowId/revisions/:id/promotions')
	@ProjectScope('workflow:update')
	async stage(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const i = UpdateGitOpsVersionSchema.safeParse(req.body);
		if (!i.success || i.data.targetEnvironment !== 'staging')
			throw new BadRequestError(
				'Production activation requires the canonical reviewed F53 bridge.',
			);
		const key = requestKey(req);
		return await this.native(
			req,
			res,
			projectId,
			workflowId,
			async (svc, p, s) => await svc.stage(p, s, id, key, i.data),
		);
	}
	@Post('/:projectId/:workflowId/revisions/:id/rollback')
	@ProjectScope('workflow:update')
	async reviewedRollback(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const input = F05BridgePromotionSchema.shape.request
			.omit({ operationRef: true, revisionId: true })
			.safeParse(req.body);
		if (!input.success)
			throw new BadRequestError('Independent reviewed rollback evidence is required.');
		const key = requestKey(req);
		return await this.native(req, res, projectId, workflowId, async (svc, p, s) => {
			const operationRef =
				'f05-rollback:' +
				createHash('sha256')
					.update(JSON.stringify([p.tenantId, p.actorId, s.workflowId, key]))
					.digest('hex');
			return await svc.rollbackQueue({
				principal: p,
				scope: s,
				request: { ...input.data, operationRef, revisionId: id },
			});
		});
	}
	@Get('/:projectId/:workflowId/promotions/:id')
	@ProjectScope('workflow:read')
	async promotion(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		return await this.native(
			req,
			res,
			projectId,
			workflowId,
			async (svc, p, s) => await svc.promotionMetadata(p, s, id),
		);
	}
	@Get('/:projectId/:workflowId/promotions/:id/events')
	@ProjectScope('workflow:read')
	async events(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<void> {
		await this.native(req, res, projectId, workflowId, async (svc, p, s) => {
			let state = await svc.promotionMetadata(p, s, id),
				last = '';
			res.status(200);
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('Cache-Control', 'no-store');
			res.setHeader('X-Accel-Buffering', 'no');
			res.flushHeaders();
			for (let i = 0; i < 10 && !res.destroyed; i++) {
				const data = JSON.stringify(state);
				if (data !== last) {
					res.write('event: gitops-promotion\ndata: ' + data + '\n\n');
					last = data;
				}
				if (state.status === 'applied') break;
				await sleep(1000);
				if (res.destroyed) break;
				try {
					state = await svc.promotionMetadata(p, s, id);
				} catch {
					break;
				}
			}
			if (!res.destroyed) res.end();
		});
	}
}
