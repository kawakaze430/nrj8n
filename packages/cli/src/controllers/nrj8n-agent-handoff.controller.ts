import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	ProjectRepository,
	Person,
	ProjectRelation,
	type EntityManager,
	type AuthenticatedRequest,
} from '@n8n/db';
import {
	Get,
	Param,
	Post,
	ProjectScope,
	RestController,
	RootLevelController,
} from '@n8n/decorators';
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
import { userHasScopes } from '@/permissions.ee/check-access';
import {
	AgentHandoffError,
	AgentHandoffService,
	ConfiguredAgentHandoffRuntime,
	VerifiedAgentHandoffService,
	ProviderSuspendSchema,
	VerifiedHandoffDecisionSchema,
	HANDOFF_PROVIDER_KEY_PREFIX,
	type HandoffPrincipal,
	type HandoffRuntimeAccess,
	type AgentHandoffPayload,
	CreateAgentHandoffSchema,
	createAgentHandoffTransaction,
	createNrj8nQueryExecutor,
	decideAgentHandoffTransaction,
	InstanceSettings,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PostgresBatch11FeatureRepository,
	PostgresTenantRateLimiter,
	PostgresUsageLedgerRepository,
	SPOOFABLE_IDENTITY_HEADERS,
	type SqlQueryExecutor,
	UpdateAgentHandoffSchema,
} from 'n8n-core';
import { createHmac } from 'node:crypto';

type HandoffRow = NonNullable<
	Awaited<ReturnType<PostgresBatch11FeatureRepository<AgentHandoffPayload>['findById']>>
>;

function publicHandoff(row: HandoffRow) {
	return {
		id: row.id,
		version: row.version,
		status: row.payload.status,
		agentSessionId: row.payload.agentSessionId,
		sourceSystem: row.payload.sourceSystem,
		requiredApprovals: row.payload.requiredApprovals,
		approvals: row.payload.approvalActorIds.length,
		callbackExpiresAtMs: row.payload.callbackExpiresAtMs,
		idleVmMinutesBurned: row.payload.idleVmMinutesBurned,
		providerAttested: row.payload.providerEvidence !== undefined,
		resumedAt: row.payload.resumedAt,
		createdAt: row.createdAt,
		updatedAt: row.updatedAt,
	};
}

/** Native project-admin approval surface. External callbacks are queued, never sent here. */
@RestController('/nrj8n')
export class Nrj8nAgentHandoffController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
		private readonly instanceSettings: InstanceSettings,
	) {}

	private async requireProject(req: AuthenticatedRequest, projectId: string) {
		for (const [header, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			) {
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
			}
		}
		if (!(await this.projectRepository.existsBy({ id: projectId }))) {
			throw new NotFoundError('Project not found.');
		}
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres') {
			throw new ServiceUnavailableError('NRJ8N agent handoff requires PostgreSQL.');
		}
	}

	private idempotencyKey(req: AuthenticatedRequest): string {
		const key = req.headers['idempotency-key'];
		const occurrences = req.rawHeaders.filter(
			(value, index) => index % 2 === 0 && value.toLowerCase() === 'idempotency-key',
		).length;
		if (typeof key !== 'string' || !key.trim() || key.length > 256 || occurrences !== 1) {
			throw new BadRequestError('Exactly one valid Idempotency-Key is required.');
		}
		return key;
	}

	private keys() {
		const root = this.instanceSettings.encryptionKey;
		return {
			signingSecret: createHmac('sha256', root).update('nrj8n-f51-signing-v1').digest('hex'),
			encryptionKey: createHmac('sha256', root).update('nrj8n-f51-encryption-v1').digest(),
		};
	}

	private coordinator() {
		return new Nrj8nMutationCoordinator({
			databaseType: this.dataSource.options.type,
			createRunner: () => this.dataSource.createQueryRunner(),
			tablePrefix: this.databaseConfig.tablePrefix,
		});
	}

	private async withExecutor<T>(work: (db: SqlQueryExecutor) => Promise<T>): Promise<T> {
		const runner = this.dataSource.createQueryRunner();
		try {
			await runner.connect();
			return await work(createNrj8nQueryExecutor(runner, this.databaseConfig.tablePrefix));
		} finally {
			await runner.release();
		}
	}

	private async admit(projectId: string, bucket: string, res: Response) {
		await this.withExecutor(async (db) => {
			const limiter = new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 1 });
			const decision = await limiter.consume(projectId, bucket);
			if (!decision.allowed) {
				res.setHeader('Retry-After', String(decision.retryAfterSeconds));
				throw new TooManyRequestsError('Project handoff request rate exceeded.');
			}
		});
	}

	private mapError(error: unknown): never {
		if (error instanceof AgentHandoffError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409) {
				throw new ConflictError(error.message, undefined, { code: error.code });
			}
		}
		if (error instanceof Nrj8nIdempotencyConflict) {
			throw new ConflictError(error.message, undefined, { code: error.code });
		}
		throw error instanceof Error ? error : new Error('Agent handoff operation failed.');
	}

	@Post('/projects/:projectId/agent-checkpoint-handoffs')
	@ProjectScope('project:update')
	async create(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		const key = this.idempotencyKey(req);
		if (key.startsWith(HANDOFF_PROVIDER_KEY_PREFIX))
			throw new BadRequestError('Reserved native provider key.');
		const input = CreateAgentHandoffSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid agent checkpoint handoff.');
		await this.admit(projectId, 'f51:write', res);
		const principal = { tenantId: projectId, actorId: req.user.id };
		const keys = this.keys();
		try {
			const created = await createAgentHandoffTransaction(
				this.coordinator(),
				principal,
				key,
				input.data,
				keys,
			);
			const output = await this.withExecutor(async (db) => {
				const repo = new PostgresBatch11FeatureRepository<AgentHandoffPayload>(
					db,
					'nrj8n_agent_checkpoint_handoffs_f51',
				);
				const row = await repo.findById(projectId, created.result.handoffId);
				if (!row) throw new NotFoundError('Handoff not found.');
				const service = new AgentHandoffService(
					repo,
					new PostgresUsageLedgerRepository(db),
					keys.signingSecret,
					keys.encryptionKey,
				);
				return {
					...publicHandoff(row),
					callbackTokenSignature: service.issueCallbackToken(principal, row),
					deduplicated: created.deduplicated,
				};
			});
			res.setHeader('Cache-Control', 'no-store');
			res.status(created.deduplicated ? 200 : 201);
			return output;
		} catch (error) {
			return this.mapError(error);
		}
	}

	@Post('/projects/:projectId/agent-checkpoint-handoffs/:handoffId/decision')
	@ProjectScope('project:update')
	async decide(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('handoffId') handoffId: string,
	) {
		await this.requireProject(req, projectId);
		const key = this.idempotencyKey(req);
		const input = UpdateAgentHandoffSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid handoff decision.');
		await this.admit(projectId, 'f51:write', res);
		try {
			const decision = await decideAgentHandoffTransaction(
				this.coordinator(),
				{ tenantId: projectId, actorId: req.user.id },
				key,
				handoffId,
				input.data,
				this.keys(),
			);
			return { ...decision.result, deduplicated: decision.deduplicated };
		} catch (error) {
			return this.mapError(error);
		}
	}

	@Get('/projects/:projectId/agent-checkpoint-handoffs')
	@ProjectScope('project:update')
	async list(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		await this.admit(projectId, 'f51:read', res);
		return await this.withExecutor(async (db) => {
			const repo = new PostgresBatch11FeatureRepository<AgentHandoffPayload>(
				db,
				'nrj8n_agent_checkpoint_handoffs_f51',
			);
			const rows = await repo.listByTenant(projectId, 50);
			return { entries: rows.map(publicHandoff), limit: 50 };
		});
	}

	@Get('/projects/:projectId/agent-checkpoint-handoffs/:handoffId')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('handoffId') handoffId: string,
	) {
		await this.requireProject(req, projectId);
		await this.admit(projectId, 'f51:read', res);
		return await this.withExecutor(async (db) => {
			const repo = new PostgresBatch11FeatureRepository<AgentHandoffPayload>(
				db,
				'nrj8n_agent_checkpoint_handoffs_f51',
			);
			const row = await repo.findById(projectId, handoffId);
			if (!row) throw new NotFoundError('Handoff not found.');
			return publicHandoff(row);
		});
	}
}

/** R38/R40 provider-only suspended checkpoint registration and assigned human
 * approval. Legacy project REST remains compatible, but unverified intents
 * cannot invoke a provider restore. */
@RootLevelController('/r03/v1/workflows')
export class Nrj8nVerifiedAgentHandoffController {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly instance: InstanceSettings,
	) {}
	private async acl(manager: EntityManager, p: HandoffPrincipal, _action: HandoffRuntimeAccess) {
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!actor ||
			actor.isPending ||
			!(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId }))
		)
			return false;
		try {
			return await userHasScopes(
				actor,
				['project:update'],
				false,
				{ projectId: p.tenantId },
				manager,
			);
		} catch {
			return false;
		}
	}
	private fail(error: unknown): never {
		if (error instanceof AgentHandoffError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
			throw new ConflictError(error.message, undefined, { code: error.code });
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof TypeError)
			throw new BadRequestError('Invalid verified agent handoff request.');
		throw error;
	}
	private key(req: Request) {
		const value = req.headers['idempotency-key'],
			count = req.rawHeaders.filter(
				(v, i) => i % 2 === 0 && v.toLowerCase() === 'idempotency-key',
			).length;
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			Buffer.byteLength(value, 'utf8') > 256 ||
			count !== 1
		)
			throw new BadRequestError('Exactly one valid Idempotency-Key required.');
		return value;
	}
	private async service(
		req: Request,
		res: Response,
		p: HandoffPrincipal,
		work: (service: VerifiedAgentHandoffService) => Promise<unknown>,
		native = true,
	) {
		for (const [header, value] of Object.entries(req.headers))
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === header.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		if (!this.source.isInitialized || this.source.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native agent handoff requires PostgreSQL.');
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
		let authority: ConfiguredAgentHandoffRuntime;
		try {
			authority = new ConfiguredAgentHandoffRuntime(
				process.env.NRJ8N_F51_RUNTIME ?? '',
				(name) => process.env[name],
				async (person, action) =>
					await this.acl(
						txRunner?.isTransactionActive ? txRunner.manager : source.manager,
						person,
						action,
					),
			);
		} catch {
			throw new ServiceUnavailableError('Verified R38/R40 runtime authority not configured.');
		}
		const root = this.instance.encryptionKey,
			keys = {
				signingSecret: createHmac('sha256', root).update('nrj8n-f51-signing-v1').digest('hex'),
				encryptionKey: createHmac('sha256', root).update('nrj8n-f51-encryption-v1').digest(),
			};
		try {
			if (native) {
				if (!(await this.acl(source.manager, p, 'read')))
					throw new ForbiddenError('Native handoff project permission denied.');
				const limit = await new PostgresTenantRateLimiter(db, {
					capacity: 60,
					refillPerSecond: 1,
				}).consume(p.tenantId, 'f51:verified:' + p.actorId);
				if (!limit.allowed) {
					res.setHeader('Retry-After', String(limit.retryAfterSeconds));
					throw new TooManyRequestsError('Agent handoff rate exceeded.');
				}
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(new VerifiedAgentHandoffService(db, coordinator, authority, keys));
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/suspend-handoff', { skipAuth: true, ipRateLimit: true })
	async register(req: Request, res: Response): Promise<void> {
		const proof = ProviderSuspendSchema.safeParse(req.body);
		if (!proof.success) throw new BadRequestError('Signed stopped checkpoint evidence required.');
		const token = req.get('Authorization')?.match(/^Bearer ([!-~]{32,8192})$/)?.[1];
		if (!token) throw new ForbiddenError('Scoped provider registration credential required.');
		const result = await this.service(
			req,
			res,
			proof.data.body.principal,
			async (s) => await s.register(proof.data, token),
			false,
		);
		res.status(200).json(result);
	}
	@Get('/:projectId/handoffs')
	@ProjectScope('project:update')
	async list(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const after = (req.query as Record<string, unknown>).after;
		if (after !== undefined && !z.string().uuid().safeParse(after).success)
			throw new BadRequestError('Invalid handoff cursor.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(
			req,
			res,
			p,
			async (s) => await s.list(p, typeof after === 'string' ? after : undefined),
		);
	}
	@Get('/:projectId/handoffs/:id')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		if (!z.string().uuid().safeParse(id).success) throw new BadRequestError('Invalid handoff ID.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, p, async (s) => await s.read(p, id));
	}
	@Post('/:projectId/handoffs/:id/decision')
	@ProjectScope('project:update')
	async decide(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const input = VerifiedHandoffDecisionSchema.safeParse(req.body);
		if (!input.success || !z.string().uuid().safeParse(id).success)
			throw new BadRequestError('Invalid assigned handoff decision.');
		const p = { tenantId: projectId, actorId: req.user.id },
			key = this.key(req);
		return await this.service(req, res, p, async (s) => await s.decide(p, id, key, input.data));
	}
	@Post('/:projectId/dispatch')
	@ProjectScope('project:update')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const input = z
			.object({ action: z.enum(['resume', 'cancel']) })
			.strict()
			.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Select a scoped resume or cancel topic.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.service(req, res, p, async (s) => await s.dispatch(p, input.data.action));
	}
}
