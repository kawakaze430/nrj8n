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
	ConfiguredDurableJournalAuthority,
	DurableExecutionService,
	DurableExecutionError,
	CreateDurableExecutionSchema,
	DurableJournalRegistrationSchema,
	DurableJournalStatusSchema,
	durableJournalRegistrationId,
	durableJournalRunId,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	createNrj8nQueryExecutor,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
	type DurableJournalPrincipal,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';
const Key = z.string().min(1).max(255),
	Digest = z.string().regex(/^[a-f0-9]{64}$/);
function requestKey(req: Request) {
	const value = Key.safeParse(req.get('Idempotency-Key'));
	if (!value.success) throw new BadRequestError('Idempotency-Key is required.');
	return value.data;
}
function bearer(req: Request) {
	const result = req.get('Authorization')?.match(/^Bearer ([!-~]{32,8192})$/);
	if (!result) throw new ForbiddenError('Scoped journal bridge credential required.');
	return result[1];
}
@RootLevelController('/api/v2/nrj8n/event-sourced-durable-execution-step-checkpointing')
export class Nrj8nDurableJournalController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
		private readonly sharedWorkflowRepository: SharedWorkflowRepository,
		private readonly userRepository: UserRepository,
	) {}
	private async actualAcl(
		p: DurableJournalPrincipal,
		workflowId: string,
		action: 'start' | 'execute' | 'read',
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
		if (error instanceof DurableExecutionError) {
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			throw new ConflictError(error.message);
		}
		if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
		if (error instanceof z.ZodError || error instanceof TypeError)
			throw new BadRequestError('Invalid journal or provider evidence.');
		throw error;
	}
	private async service(
		req: Request,
		res: Response,
		p: DurableJournalPrincipal,
		work: (svc: DurableExecutionService, a: ConfiguredDurableJournalAuthority) => Promise<unknown>,
		preauth?: (a: ConfiguredDurableJournalAuthority) => void,
	) {
		for (const [header, value] of Object.entries(req.headers)) {
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === header.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		}
		let a: ConfiguredDurableJournalAuthority;
		try {
			a = new ConfiguredDurableJournalAuthority(
				process.env.NRJ8N_F41_AUTHORITY ?? '',
				(name) => process.env[name],
				async (person, w, action) => await this.actualAcl(person, w, action),
			);
		} catch {
			throw new ServiceUnavailableError(
				'Native F01 source and runtime authority are not configured.',
			);
		}
		try {
			preauth?.(a);
		} catch (error) {
			return this.failure(error);
		}
		if (!(await this.projectRepository.existsBy({ id: p.tenantId })))
			throw new NotFoundError('Project not found.');
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native durable journal requires PostgreSQL.');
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
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 120,
				refillPerSecond: 2,
			}).consume(p.tenantId, 'f41:' + p.actorId);
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Durable journal request rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new DurableExecutionService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: source.options.type,
						tablePrefix: this.databaseConfig.tablePrefix,
						createRunner: () => source.createQueryRunner(),
					}),
					a,
				),
				a,
			);
		} catch (error) {
			return this.failure(error);
		}
	}
	@Post('/:projectId/runs')
	@ProjectScope('project:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const input = CreateDurableExecutionSchema.safeParse(req.body);
		if (!input.success || !input.data.revision)
			throw new BadRequestError('An immutable F01 execution revision is required.');
		const key = requestKey(req),
			p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, p, async (svc) => await svc.create(p, key, input.data));
	}
	@Get('/:projectId/runs/:runId')
	@ProjectScope('project:read')
	async get(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('runId') runId: string,
	): Promise<unknown> {
		if (!Digest.safeParse(runId).success) throw new BadRequestError('Invalid journal run ID.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, p, async (svc) => {
			const result = await svc.getById(p, runId);
			if (!result) throw new NotFoundError('Journal run unavailable.');
			return result;
		});
	}
	@Get('/:projectId/runs/:runId/journal')
	@ProjectScope('project:read')
	async journal(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('runId') runId: string,
	): Promise<unknown> {
		if (!Digest.safeParse(runId).success) throw new BadRequestError('Invalid journal run ID.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, p, async (svc) => {
			const chain = await svc.journal(p, runId);
			return {
				sequence: chain.sequence,
				tailHash: chain.tailHash,
				events: chain.events.map((e) => ({
					sequence: e.sequence,
					kind: e.kind,
					stepId: e.stepId,
					eventHash: e.eventHash,
					prevHash: e.prevHash,
				})),
			};
		});
	}
	@Post('/:projectId/dispatch')
	@ProjectScope('project:update')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, p, async (svc, a) => {
			if (!(await a.canDispatchTenant(p)))
				throw new ForbiddenError('Scoped runtime worker grant required.');
			return await svc.dispatch(p);
		});
	}
	@Post('/bridge/plan/register', { skipAuth: true, ipRateLimit: true })
	async register(req: Request, res: Response): Promise<void> {
		const input = DurableJournalRegistrationSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid canonical journal registration.');
		const { principal, workflowId, request } = input.data,
			token = bearer(req);
		if (
			request.operationId !==
			durableJournalRegistrationId(principal, workflowId, request.executionId, request.revision)
		)
			throw new BadRequestError('Invalid canonical registration operation.');
		const reply = await this.service(
			req,
			res,
			principal,
			async (svc, a) => {
				const made = await svc.create(principal, request.operationId, {
					workflowId,
					executionId: request.executionId,
					revision: request.revision,
					expectedPlanDigest: request.planDigest,
				});
				const runId = durableJournalRunId(principal, workflowId, request.executionId);
				if (!made || made.id !== runId)
					throw new ConflictError('Canonical journal registration mismatch.');
				const receipt = await svc.projection(principal, runId);
				if (receipt.planDigest !== request.planDigest || receipt.revision !== request.revision)
					throw new ConflictError('Canonical journal plan mismatch.');
				return a.signProjection(principal, workflowId, 'plan/register', request, receipt);
			},
			(a) => a.authenticateRegistration(principal, workflowId, request.revision, token),
		);
		res.status(200).json(reply);
	}
	@Post('/bridge/run/status', { skipAuth: true, ipRateLimit: true })
	async status(req: Request, res: Response): Promise<void> {
		const input = DurableJournalStatusSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid canonical journal status request.');
		const { principal, workflowId, request } = input.data,
			token = bearer(req);
		if (
			request.operationId !==
				durableJournalRegistrationId(
					principal,
					workflowId,
					request.executionId,
					request.revision,
				) ||
			request.runId !== durableJournalRunId(principal, workflowId, request.executionId)
		)
			throw new BadRequestError('Invalid canonical journal identity.');
		const reply = await this.service(
			req,
			res,
			principal,
			async (svc, a) => {
				const receipt = await svc.projection(principal, request.runId);
				if (receipt.planDigest !== request.planDigest || receipt.revision !== request.revision)
					throw new ConflictError('Canonical journal plan mismatch.');
				return a.signProjection(principal, workflowId, 'run/status', request, receipt);
			},
			(a) => a.authenticateRegistration(principal, workflowId, request.revision, token),
		);
		res.status(200).json(reply);
	}
	@Post('/bridge/replay/journal', { skipAuth: true, ipRateLimit: true })
	async replayEvidence(req: Request, res: Response): Promise<void> {
		const input = DurableJournalStatusSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid replay journal request.');
		const { principal, workflowId, request } = input.data,
			token = bearer(req);
		if (
			request.operationId !==
				durableJournalRegistrationId(
					principal,
					workflowId,
					request.executionId,
					request.revision,
				) ||
			request.runId !== durableJournalRunId(principal, workflowId, request.executionId)
		)
			throw new BadRequestError('Invalid canonical journal identity.');
		const reply = await this.service(
			req,
			res,
			principal,
			async (svc, a) => {
				const receipt = await svc.projection(principal, request.runId, true);
				if (receipt.planDigest !== request.planDigest || receipt.revision !== request.revision)
					throw new ConflictError('Replay journal scope mismatch.');
				return a.signProjection(principal, workflowId, 'replay/journal', request, receipt);
			},
			(a) => a.authenticateReplay(principal, workflowId, request.revision, token),
		);
		res.status(200).json(reply);
	}
}
