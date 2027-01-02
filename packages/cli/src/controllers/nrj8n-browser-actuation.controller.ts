import { DatabaseConfig } from '@n8n/config';
import { DataSource, SharedWorkflowRepository, type AuthenticatedRequest } from '@n8n/db';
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
	ConfiguredBrowserActuationAuthority,
	BrowserActuationService,
	BrowserActuationError,
	R15ProtocolError,
	CreateBrowserActuationSchema,
	SignedR15EventSchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	createNrj8nQueryExecutor,
	SPOOFABLE_IDENTITY_HEADERS,
	type BrowserScope,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Body = z
	.object({ idempotencyKey: z.string().min(1).max(255), input: CreateBrowserActuationSchema })
	.strict();
function requireClean(req: Request) {
	for (const [k, v] of Object.entries(req.headers))
		if (v !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === k.toLowerCase()))
			throw new ForbiddenError('Spoofed identity headers are forbidden.');
}
function bearer(req: Request) {
	const match = req.get('Authorization')?.match(/^Bearer ([A-Za-z0-9._~-]{32,8192})$/);
	if (!match) throw new ForbiddenError('Native R15 service credential required.');
	return match[1];
}
@RootLevelController('/api/v2/nrj8n/browser-actuation')
export class Nrj8nBrowserActuationController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly sharedWorkflowRepository: SharedWorkflowRepository,
	) {}
	private async check(projectId: string, workflowId: string) {
		if (!(await this.sharedWorkflowRepository.existsBy({ projectId, workflowId })))
			throw new NotFoundError('Workflow not found.');
	}
	private async service(
		res: Response,
		projectId: string,
		authorize: (
			p: { tenantId: string; actorId: string },
			s: BrowserScope,
			action: 'create' | 'read' | 'observe' | 'worker',
		) => Promise<boolean>,
		work: (
			svc: BrowserActuationService,
			authority: ConfiguredBrowserActuationAuthority,
		) => Promise<unknown>,
	) {
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('R15 browser evidence requires PostgreSQL.');
		let authority: ConfiguredBrowserActuationAuthority;
		try {
			authority = new ConfiguredBrowserActuationAuthority(
				process.env.NRJ8N_R15_AUTHORITY ?? '',
				(name) => process.env[name],
				authorize,
			);
		} catch {
			throw new ServiceUnavailableError('Native R15 authority not configured.');
		}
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
			res.setHeader('Cache-Control', 'no-store');
			const result = await work(
				new BrowserActuationService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: this.dataSource.options.type,
						createRunner: () => this.dataSource.createQueryRunner(),
						tablePrefix: this.databaseConfig.tablePrefix,
					}),
					authority,
					authority.encryptionKey,
				),
				authority,
			);
			return result;
		} catch (error) {
			if (error instanceof BrowserActuationError) {
				if (error.statusCode === 403) throw new ForbiddenError(error.message);
				if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
				if (error.statusCode === 429) throw new TooManyRequestsError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof R15ProtocolError || error instanceof Nrj8nIdempotencyConflict)
				throw new ConflictError(error.message);
			if (error instanceof z.ZodError) throw new BadRequestError('Invalid native R15 request.');
			throw error;
		}
	}
	private nativeUser(req: AuthenticatedRequest, projectId: string, workflowId: string) {
		return async (
			p: { tenantId: string; actorId: string },
			s: BrowserScope,
			action: 'create' | 'read' | 'observe' | 'worker',
		) => {
			if (
				p.tenantId !== projectId ||
				p.actorId !== req.user.id ||
				s.workspaceId !== projectId ||
				s.workflowId !== workflowId ||
				action === 'worker'
			)
				return false;
			try {
				return await userHasScopes(
					req.user,
					[action === 'read' ? 'workflow:read' : 'workflow:update'],
					false,
					{ workflowId },
				);
			} catch {
				return false;
			}
		};
	}
	@Post('/:projectId/:workflowId')
	@ProjectScope('workflow:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		requireClean(req);
		await this.check(projectId, workflowId);
		const body = Body.safeParse(req.body);
		if (
			!body.success ||
			body.data.input.workspaceId !== projectId ||
			body.data.input.workflowId !== workflowId
		)
			throw new BadRequestError('Invalid native R15 scope.');
		return await this.service(
			res,
			projectId,
			this.nativeUser(req, projectId, workflowId),
			async (svc) =>
				await svc.create(
					{ tenantId: projectId, actorId: req.user.id },
					body.data.idempotencyKey,
					body.data.input,
				),
		);
	}
	@Post('/:projectId/:workflowId/node', { skipAuth: true, ipRateLimit: true })
	async node(
		req: Request,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		requireClean(req);
		const token = bearer(req),
			body = Body.safeParse(req.body as unknown);
		if (
			!body.success ||
			body.data.input.workspaceId !== projectId ||
			body.data.input.workflowId !== workflowId
		)
			throw new BadRequestError('Invalid native R15 scope.');
		await this.check(projectId, workflowId);
		let actorId = '';
		return await this.service(
			res,
			projectId,
			async (p, s, action) =>
				await Promise.resolve(
					action === 'create' &&
						p.actorId === actorId &&
						actorId !== '' &&
						p.tenantId === projectId &&
						s.workspaceId === projectId &&
						s.workflowId === workflowId &&
						s.nodeId === body.data.input.nodeId,
				),
			async (svc, a) => {
				actorId = a.authenticateNode(projectId, workflowId, body.data.input.nodeId, token);
				return await svc.create(
					{ tenantId: projectId, actorId },
					body.data.idempotencyKey,
					body.data.input,
				);
			},
		);
	}
	@Post('/:projectId/:workflowId/:id/events', { skipAuth: true, ipRateLimit: true })
	async events(
		req: Request,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		requireClean(req);
		const token = bearer(req),
			body = SignedR15EventSchema.safeParse(req.body as unknown);
		if (
			!body.success ||
			body.data.event.scope.tenantId !== projectId ||
			body.data.event.scope.workspaceId !== projectId ||
			body.data.event.scope.workflowId !== workflowId
		)
			throw new BadRequestError('Invalid signed R15 scope.');
		await this.check(projectId, workflowId);
		let actorId = '';
		return await this.service(
			res,
			projectId,
			async (p, s, action) =>
				await Promise.resolve(
					action === 'observe' &&
						p.actorId === actorId &&
						actorId !== '' &&
						p.tenantId === projectId &&
						s.workspaceId === projectId &&
						s.workflowId === workflowId &&
						s.nodeId === body.data.event.scope.nodeId,
				),
			async (svc, a) => {
				actorId = a.authenticateObservation(body.data.event.scope, token);
				return await svc.observe({ tenantId: projectId, actorId }, id, body.data);
			},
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
		requireClean(req);
		await this.check(projectId, workflowId);
		return await this.service(
			res,
			projectId,
			this.nativeUser(req, projectId, workflowId),
			async (svc) => await svc.getById({ tenantId: projectId, actorId: req.user.id }, id),
		);
	}
	@Get('/:projectId/:workflowId/:id/artifacts/:artifactId')
	@ProjectScope('workflow:read')
	async artifact(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('id') id: string,
		@Param('artifactId') artifactId: string,
	): Promise<unknown> {
		requireClean(req);
		await this.check(projectId, workflowId);
		return await this.service(
			res,
			projectId,
			this.nativeUser(req, projectId, workflowId),
			async (svc) => {
				const v = await svc.artifact({ tenantId: projectId, actorId: req.user.id }, id, artifactId);
				return v.kind === 'json'
					? v
					: { kind: v.kind, mime: v.mime, base64: v.bytes.toString('base64') };
			},
		);
	}
}
