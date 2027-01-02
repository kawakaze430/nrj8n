import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import { Get, Post, Options, Param, ProjectScope, RootLevelController } from '@n8n/decorators';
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
	ConfiguredEmbedAuthority,
	EmbeddedIpaasService,
	EmbeddedIpaasError,
	EmbedProtocolError,
	CreateEmbeddedIpaasSchema,
	IssueEmbedSessionSchema,
	UpdateEmbeddedIpaasSchema,
	BeginEmbedOAuthSchema,
	FinishEmbedOAuthSchema,
	EmbeddedDag,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Key = z.string().min(1).max(255),
	Id = z.string().uuid();
const Register = z.object({ idempotencyKey: Key, input: CreateEmbeddedIpaasSchema }).strict();
const Admin = z.discriminatedUnion('action', [
	z.object({ action: z.literal('issue'), input: IssueEmbedSessionSchema }).strict(),
	z
		.object({ action: z.literal('update'), idempotencyKey: Key, input: UpdateEmbeddedIpaasSchema })
		.strict(),
]);
const EmbedAction = z.discriminatedUnion('action', [
	z.object({ action: z.literal('connections') }).strict(),
	z.object({ action: z.literal('oauth-begin'), input: BeginEmbedOAuthSchema }).strict(),
	z.object({ action: z.literal('oauth-finish'), input: FinishEmbedOAuthSchema }).strict(),
	z.object({ action: z.literal('compile'), idempotencyKey: Key, dag: EmbeddedDag }).strict(),
	z.object({ action: z.literal('execute'), idempotencyKey: Key, dag: EmbeddedDag }).strict(),
	z.object({ action: z.literal('invocation'), id: Id }).strict(),
	z.object({ action: z.literal('revoke-connection'), id: Id, idempotencyKey: Key }).strict(),
]);
function rejectSpoofed(req: Request) {
	for (const [key, value] of Object.entries(req.headers))
		if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === key.toLowerCase()))
			throw new ForbiddenError('Spoofed identity headers are forbidden.');
}
function cors(res: Response, origin: string) {
	res.vary('Origin');
	res.setHeader('Access-Control-Allow-Origin', origin);
	res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
	res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
	res.setHeader('Cache-Control', 'no-store');
}
function bearer(req: Request) {
	const value = req.get('Authorization'),
		match = value?.match(/^Bearer ([A-Za-z0-9_.-]{1,10000})$/);
	if (!match) throw new ForbiddenError('Scoped embedded session required.');
	return match[1];
}
@RootLevelController('/api/v2/nrj8n/embedded-ipaas')
export class Nrj8nEmbeddedIpaasController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
	) {}
	private async service(
		res: Response,
		work: (svc: EmbeddedIpaasService) => Promise<unknown>,
		adminReq?: AuthenticatedRequest,
		projectId?: string,
	) {
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native embedded customer evidence requires PostgreSQL.');
		let authority: ConfiguredEmbedAuthority;
		try {
			authority = new ConfiguredEmbedAuthority(
				process.env.NRJ8N_EMBED_AUTHORITY ?? '',
				(name) => process.env[name],
				async (p, workspaceId) => {
					if (
						!adminReq ||
						!projectId ||
						p.actorId !== adminReq.user.id ||
						p.tenantId !== projectId ||
						workspaceId !== projectId
					)
						return false;
					try {
						return await userHasScopes(adminReq.user, ['project:update'], false, { projectId });
					} catch {
						return false;
					}
				},
			);
		} catch {
			throw new ServiceUnavailableError('Native embedded authority is not configured.');
		}
		const source = this.dataSource;
		// Release read connections before transactional embedded mutations.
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
			if (adminReq && projectId) {
				const limit = await new PostgresTenantRateLimiter(db, {
					capacity: 60,
					refillPerSecond: 1,
				}).consume(projectId, 'f55:admin');
				if (!limit.allowed) {
					res.setHeader('Retry-After', String(limit.retryAfterSeconds));
					throw new TooManyRequestsError('Embedded administration rate exceeded.');
				}
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new EmbeddedIpaasService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: this.dataSource.options.type,
						createRunner: () => this.dataSource.createQueryRunner(),
						tablePrefix: this.databaseConfig.tablePrefix,
					}),
					authority,
					authority.issuer,
					authority.signKey,
					authority.verifyKey,
					authority.pkceKey,
				),
			);
		} catch (error) {
			if (error instanceof EmbeddedIpaasError) {
				if (error.statusCode === 403) throw new ForbiddenError(error.message);
				if (error.statusCode === 429) throw new TooManyRequestsError(error.message);
				if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof EmbedProtocolError) throw new ForbiddenError(error.message);
			if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
			if (error instanceof z.ZodError) throw new BadRequestError('Invalid embedded request.');
			throw error;
		}
	}
	private async adminProject(req: AuthenticatedRequest, projectId: string) {
		rejectSpoofed(req);
		if (!(await this.projectRepository.existsBy({ id: projectId })))
			throw new NotFoundError('Project not found.');
	}
	@Post('/:projectId/admin')
	@ProjectScope('project:update')
	async register(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		await this.adminProject(req, projectId);
		const p = Register.safeParse(req.body);
		if (!p.success || p.data.input.workspaceId !== projectId)
			throw new BadRequestError('Invalid customer registration.');
		return await this.service(
			res,
			async (svc) =>
				await svc.create(
					{ tenantId: projectId, actorId: req.user.id },
					p.data.idempotencyKey,
					p.data.input,
				),
			req,
			projectId,
		);
	}
	@Get('/:projectId/admin/:registrationId')
	@ProjectScope('project:read')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('registrationId') registrationId: string,
	): Promise<unknown> {
		await this.adminProject(req, projectId);
		return await this.service(
			res,
			async (svc) =>
				await svc.getById({ tenantId: projectId, actorId: req.user.id }, registrationId),
			req,
			projectId,
		);
	}
	@Post('/:projectId/admin/:registrationId')
	@ProjectScope('project:update')
	async administration(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('registrationId') registrationId: string,
	): Promise<unknown> {
		await this.adminProject(req, projectId);
		const p = Admin.safeParse(req.body);
		if (!p.success) throw new BadRequestError('Invalid embedded administration operation.');
		return await this.service(
			res,
			async (svc) => {
				const actor = { tenantId: projectId, actorId: req.user.id };
				return p.data.action === 'issue'
					? await svc.issue(actor, registrationId, p.data.input)
					: await svc.update(actor, p.data.idempotencyKey, registrationId, p.data.input);
			},
			req,
			projectId,
		);
	}
	@Options('/:projectId/client/:registrationId', { skipAuth: true, ipRateLimit: true })
	async preflight(
		req: Request,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('registrationId') registrationId: string,
	): Promise<void> {
		rejectSpoofed(req);
		const origin = req.get('Origin');
		if (!origin || req.get('Access-Control-Request-Method') !== 'POST')
			throw new ForbiddenError('Embedded origin required.');
		await this.service(res, async (svc) => {
			if (!(await svc.originAllowed(projectId, registrationId, origin)))
				throw new ForbiddenError('Embedded origin not allowed.');
			cors(res, origin);
			return null;
		});
		res.status(204).end();
	}
	@Post('/:projectId/client/:registrationId', { skipAuth: true, ipRateLimit: true })
	async client(
		req: Request,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('registrationId') registrationId: string,
	): Promise<unknown> {
		rejectSpoofed(req);
		const origin = req.get('Origin'),
			token = bearer(req);
		if (!origin) throw new ForbiddenError('Embedded browser origin required.');
		const p = EmbedAction.safeParse(req.body);
		if (!p.success) throw new BadRequestError('Invalid embedded client request.');
		return await this.service(res, async (svc) => {
			if (!(await svc.originAllowed(projectId, registrationId, origin)))
				throw new ForbiddenError('Embedded origin not allowed.');
			cors(res, origin);
			const i = p.data;
			switch (i.action) {
				case 'connections':
					return await svc.listConnections(projectId, registrationId, origin, token);
				case 'oauth-begin':
					return await svc.beginOAuth(projectId, registrationId, origin, token, i.input);
				case 'oauth-finish':
					return await svc.finishOAuth(projectId, registrationId, origin, token, i.input);
				case 'compile':
					return await svc.compile(
						projectId,
						registrationId,
						origin,
						token,
						i.idempotencyKey,
						i.dag,
					);
				case 'execute':
					return await svc.execute(
						projectId,
						registrationId,
						origin,
						token,
						i.idempotencyKey,
						i.dag,
					);
				case 'invocation':
					return await svc.invocation(projectId, registrationId, origin, token, i.id);
				case 'revoke-connection':
					return await svc.revoke(projectId, registrationId, origin, token, i.idempotencyKey, i.id);
			}
		});
	}
}
