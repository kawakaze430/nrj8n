import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	SharedWorkflowRepository,
	SharedCredentialsRepository,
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
	CapabilityCredentialService,
	CapabilityCredentialError,
	ConfiguredCapabilityAuthority,
	CapabilityPrincipalSchema,
	CreateCapabilityGrantSchema,
	ConsumeCapabilityGrantSchema,
	UpdateCapabilityGrantSchema,
	canonicalNrj8nJson,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	createNrj8nQueryExecutor,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
	type CapabilityContext,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().regex(/^[a-f0-9]{64}$/),
	Key = z.string().min(1).max(255);
const Issue = z
	.object({ principal: CapabilityPrincipalSchema, input: CreateCapabilityGrantSchema })
	.strict();
const Json = z.custom<unknown>((value) => {
	try {
		return Buffer.byteLength(canonicalNrj8nJson(value), 'utf8') <= 65536;
	} catch {
		return false;
	}
});
const Lookup = z
	.object({
		principal: CapabilityPrincipalSchema,
		input: CreateCapabilityGrantSchema.omit({ ttlSeconds: true }),
	})
	.strict();
const Execute = z
	.object({
		principal: CapabilityPrincipalSchema,
		input: ConsumeCapabilityGrantSchema,
		payload: Json,
	})
	.strict();
type Principal = z.infer<typeof CapabilityPrincipalSchema>;
type AclPhase = 'issue' | 'consume' | 'read' | 'revoke';
function key(req: Request) {
	const result = Key.safeParse(req.get('Idempotency-Key'));
	if (!result.success) throw new BadRequestError('Idempotency-Key required.');
	return result.data;
}
function bearer(req: Request) {
	const result = req.get('Authorization')?.match(/^Bearer ([!-~]{32,8192})$/);
	if (!result) throw new ForbiddenError('Scoped capability worker credential required.');
	return result[1];
}
function context(
	p: Principal,
	input: z.input<typeof CreateCapabilityGrantSchema> | z.input<typeof ConsumeCapabilityGrantSchema>,
): CapabilityContext {
	return {
		...p,
		workflowId: input.workflowId,
		executionId: input.executionId,
		stepId: input.stepId,
		nodeId: input.nodeId,
		credentialRef: input.credentialRef,
		action: input.action,
		inputDigest: input.inputDigest,
	};
}
@RootLevelController('/api/v2/nrj8n/step-capabilities')
export class Nrj8nStepCapabilitiesController {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly workflowRepo: SharedWorkflowRepository,
		private readonly credentialRepo: SharedCredentialsRepository,
		private readonly userRepo: UserRepository,
	) {}
	private async workflowAcl(p: Principal, workflowId: string, phase: AclPhase) {
		if (!(await this.workflowRepo.existsBy({ projectId: p.tenantId, workflowId }))) return false;
		const user = await this.userRepo.findByIdWithRole(p.actorId);
		if (!user) return false;
		try {
			return await userHasScopes(
				user,
				[
					phase === 'read'
						? 'workflow:read'
						: phase === 'revoke'
							? 'workflow:update'
							: 'workflow:execute',
				],
				false,
				{ workflowId },
			);
		} catch {
			return false;
		}
	}
	private async acl(p: Principal, c: CapabilityContext, phase: AclPhase) {
		if (
			c.tenantId !== p.tenantId ||
			c.actorId !== p.actorId ||
			!(await this.workflowAcl(p, c.workflowId, phase))
		)
			return false;
		if (phase === 'read' || phase === 'revoke') return true;
		if (
			!(await this.credentialRepo.existsBy({
				projectId: p.tenantId,
				credentialsId: c.credentialRef,
			}))
		)
			return false;
		const user = await this.userRepo.findByIdWithRole(p.actorId);
		if (!user) return false;
		try {
			return await userHasScopes(user, ['credential:read'], false, {
				credentialId: c.credentialRef,
			});
		} catch {
			return false;
		}
	}
	private fail(error: unknown): never {
		if (error instanceof CapabilityCredentialError) {
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			throw new ConflictError(error.message);
		}
		if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
		if (error instanceof z.ZodError || error instanceof TypeError)
			throw new BadRequestError('Invalid scoped capability request.');
		throw error;
	}
	private async service(
		req: Request,
		res: Response,
		p: Principal,
		work: (
			service: CapabilityCredentialService,
			a: ConfiguredCapabilityAuthority,
		) => Promise<unknown>,
		preauth?: (a: ConfiguredCapabilityAuthority) => void,
	) {
		for (const [header, value] of Object.entries(req.headers))
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === header.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		let authority: ConfiguredCapabilityAuthority;
		try {
			authority = new ConfiguredCapabilityAuthority(
				process.env.NRJ8N_F43_AUTHORITY ?? '',
				(name) => process.env[name],
				async (person, c, phase) => await this.acl(person, c, phase),
			);
		} catch {
			throw new ServiceUnavailableError('R22 policy and R08 broker are not configured.');
		}
		try {
			preauth?.(authority);
		} catch (error) {
			return this.fail(error);
		}
		if (!this.source.isInitialized || this.source.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native capabilities require PostgreSQL.');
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
		try {
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 120,
				refillPerSecond: 2,
			}).consume(p.tenantId, 'f43:' + p.actorId);
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Capability request rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new CapabilityCredentialService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: source.options.type,
						tablePrefix: this.config.tablePrefix,
						createRunner: () => source.createQueryRunner(),
					}),
					authority,
				),
				authority,
			);
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/bridge/capability/issue', { skipAuth: true, ipRateLimit: true })
	async issue(req: Request, res: Response): Promise<void> {
		const parsed = Issue.safeParse(req.body);
		if (!parsed.success) throw new BadRequestError('Invalid capability context.');
		const { principal, input } = parsed.data,
			token = bearer(req),
			requestKey = key(req);
		const result = await this.service(
			req,
			res,
			principal,
			async (svc) => await svc.create(principal, requestKey, input),
			(a) => a.authenticateWorker(principal, context(principal, input), token),
		);
		res.status(200).json(result);
	}
	@Post('/bridge/action/execute', { skipAuth: true, ipRateLimit: true })
	async execute(req: Request, res: Response): Promise<void> {
		const parsed = Execute.safeParse(req.body);
		if (!parsed.success) throw new BadRequestError('Invalid scoped action.');
		const { principal, input, payload } = parsed.data,
			token = bearer(req),
			requestKey = key(req);
		const result = await this.service(
			req,
			res,
			principal,
			async (svc, a) => await a.execute(principal, svc, requestKey, input, payload),
			(a) => a.authenticateWorker(principal, context(principal, input), token),
		);
		res.status(200).json(result);
	}
	@Post('/bridge/action/lookup', { skipAuth: true, ipRateLimit: true })
	async lookup(req: Request, res: Response): Promise<void> {
		const parsed = Lookup.safeParse(req.body);
		if (!parsed.success) throw new BadRequestError('Invalid scoped action lookup.');
		const { principal, input } = parsed.data,
			token = bearer(req),
			scope = context(principal, input);
		const result = await this.service(
			req,
			res,
			principal,
			async (_svc, a) => await a.lookup(principal, scope),
			(a) => a.authenticateWorker(principal, scope, token),
		);
		res.status(200).json(result);
	}
	@Get('/:projectId/:workflowId/grants/:grantId')
	@ProjectScope('workflow:read')
	async status(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('grantId') id: string,
	): Promise<unknown> {
		if (
			!Ref.safeParse(projectId).success ||
			!Ref.safeParse(workflowId).success ||
			!Id.safeParse(id).success
		)
			throw new BadRequestError('Invalid grant scope.');
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.workflowAcl(p, workflowId, 'read')))
			throw new ForbiddenError('Native workflow access denied.');
		return await this.service(req, res, p, async (svc) => {
			const grant = await svc.getById(p, id);
			if (!grant || grant.workflowId !== workflowId) throw new NotFoundError('Grant not found.');
			return grant;
		});
	}
	@Post('/:projectId/:workflowId/grants/:grantId/revoke')
	@ProjectScope('workflow:update')
	async revoke(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('grantId') id: string,
	): Promise<unknown> {
		const input = UpdateCapabilityGrantSchema.safeParse(req.body);
		if (
			!Ref.safeParse(projectId).success ||
			!Ref.safeParse(workflowId).success ||
			!Id.safeParse(id).success ||
			!input.success
		)
			throw new BadRequestError('Invalid grant revocation.');
		const p = { tenantId: projectId, actorId: req.user.id },
			requestKey = key(req);
		if (!(await this.workflowAcl(p, workflowId, 'revoke')))
			throw new ForbiddenError('Native workflow access denied.');
		return await this.service(req, res, p, async (svc) => {
			const grant = await svc.getById(p, id);
			if (!grant || grant.workflowId !== workflowId) throw new NotFoundError('Grant not found.');
			return await svc.update(p, id, requestKey, input.data);
		});
	}
}
