import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	ProjectRepository,
	SharedWorkflowRepository,
	UserRepository,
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
import {
	createDurableDagExecution,
	ConfiguredCanonicalDagAuthority,
	CanonicalDagHandoffService,
	CanonicalDagError,
	CanonicalDagSourceReadSchema,
	CanonicalDagInputReadSchema,
	authorizeCanonicalDagDefinition,
	type DagExecutionTarget,
	type CanonicalDagPrincipal,
	type CanonicalDagAction,
	CreateDurableDagSchema,
	createNrj8nQueryExecutor,
	DagConflictError,
	DagValidationError,
	type DurableDagPayload,
	InstanceSettings,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PostgresFeatureStateRepository,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
	type SqlQueryExecutor,
} from 'n8n-core';
import { createHmac } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { userHasScopes } from '@/permissions.ee/check-access';
import { z } from 'zod';

type Row = NonNullable<
	Awaited<ReturnType<PostgresFeatureStateRepository<DurableDagPayload>['findById']>>
>;

function publicExecution(row: Row) {
	return {
		id: row.id,
		workflowName: row.payload.workflowName,
		status: row.status,
		version: row.version,
		topologicalOrder: row.payload.topologicalOrder,
		completedNodes: row.payload.completedNodes,
		degradedFallbackUsed: row.payload.degradedFallbackUsed,
		...(row.payload.executionTarget ? { executionTarget: row.payload.executionTarget } : {}),
		...(row.payload.canonicalRun ? { canonicalRun: row.payload.canonicalRun } : {}),
		createdAt: row.createdAt,
		updatedAt: row.updatedAt,
	};
}

/** Native session/project authorization; no identity or encrypted configuration from the client. */
@RestController('/nrj8n')
export class Nrj8nDurableDagController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
		private readonly instanceSettings: InstanceSettings,
		private readonly sharedWorkflowRepository: SharedWorkflowRepository,
		private readonly userRepository: UserRepository,
	) {}

	private configuredAuthority() {
		try {
			return new ConfiguredCanonicalDagAuthority(
				process.env.NRJ8N_F01_AUTHORITY ?? '',
				(name) => process.env[name],
				async (p, t, a) => await this.actualWorkflowAcl(p, t, a),
			);
		} catch {
			throw new ServiceUnavailableError('Canonical workflow authority is not configured.');
		}
	}

	private async actualWorkflowAcl(
		p: CanonicalDagPrincipal,
		target: DagExecutionTarget,
		action: CanonicalDagAction,
	) {
		if (
			!(await this.sharedWorkflowRepository.existsBy({
				projectId: p.tenantId,
				workflowId: target.workflowId,
			}))
		)
			return false;
		const user = await this.userRepository.findByIdWithRole(p.actorId);
		if (!user) return false;
		try {
			const scope =
				action === 'create' || action === 'dispatch' ? 'workflow:update' : 'workflow:read';
			return await userHasScopes(user, [scope], false, { workflowId: target.workflowId });
		} catch {
			return false;
		}
	}

	private canonicalFailure(error: unknown): never {
		if (error instanceof CanonicalDagError) {
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
			throw new ConflictError(error.message);
		}
		if (error instanceof z.ZodError) throw new BadRequestError('Invalid canonical DAG request.');
		if (error instanceof Nrj8nIdempotencyConflict || error instanceof DagConflictError)
			throw new ConflictError(error.message);
		throw error;
	}

	async canonical(
		req: Request,
		res: Response,
		p: CanonicalDagPrincipal,
		work: (
			service: CanonicalDagHandoffService,
			authority: ConfiguredCanonicalDagAuthority,
		) => Promise<unknown>,
		preauth?: (authority: ConfiguredCanonicalDagAuthority) => void,
	) {
		for (const [header, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			)
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		}
		const authority = this.configuredAuthority();
		try {
			preauth?.(authority);
		} catch (error) {
			return this.canonicalFailure(error);
		}
		if (!(await this.projectRepository.existsBy({ id: p.tenantId })))
			throw new NotFoundError('Project not found.');
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('Canonical durable DAG requires PostgreSQL.');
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
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 120,
				refillPerSecond: 2,
			}).consume(p.tenantId, 'f01:canonical:' + p.actorId);
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Canonical DAG request rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			const service = new CanonicalDagHandoffService(
				db,
				new Nrj8nMutationCoordinator({
					databaseType: source.options.type,
					createRunner: () => source.createQueryRunner(),
					tablePrefix: this.databaseConfig.tablePrefix,
				}),
				this.encryptionKey(),
				authority,
			);
			return await work(service, authority);
		} catch (error) {
			return this.canonicalFailure(error);
		}
	}

	private encryptionKey() {
		return createHmac('sha256', this.instanceSettings.encryptionKey)
			.update('nrj8n-durable-dag-v1')
			.digest('hex');
	}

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
			throw new ServiceUnavailableError('NRJ8N durable DAG requires PostgreSQL.');
		}
	}

	private async withAdmission<T>(
		projectId: string,
		bucket: string,
		res: Response,
		work: (executor: SqlQueryExecutor) => Promise<T>,
	): Promise<T> {
		const runner = this.dataSource.createQueryRunner();
		try {
			await runner.connect();
			const executor = createNrj8nQueryExecutor(runner, this.databaseConfig.tablePrefix);
			const limiter = new PostgresTenantRateLimiter(executor, { capacity: 60, refillPerSecond: 1 });
			const decision = await limiter.consume(projectId, bucket);
			if (!decision.allowed) {
				res.setHeader('Retry-After', String(decision.retryAfterSeconds));
				throw new TooManyRequestsError('Project DAG request rate exceeded.');
			}
			return await work(executor);
		} finally {
			await runner.release();
		}
	}

	@Post('/projects/:projectId/durable-dag-workflow-runtime')
	@ProjectScope('project:update')
	async create(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		const key = req.headers['idempotency-key'];
		const occurrences = req.rawHeaders.filter(
			(value, index) => index % 2 === 0 && value.toLowerCase() === 'idempotency-key',
		).length;
		if (typeof key !== 'string' || !key.trim() || key.length > 256 || occurrences !== 1) {
			throw new BadRequestError('Exactly one valid Idempotency-Key is required.');
		}
		const input = CreateDurableDagSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid durable DAG workflow definition.');
		await this.withAdmission(projectId, 'f01:write', res, async () => undefined);
		const encryptionKey = this.encryptionKey();
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: this.dataSource.options.type,
			createRunner: () => this.dataSource.createQueryRunner(),
			tablePrefix: this.databaseConfig.tablePrefix,
		});
		try {
			if (input.data.executionTarget)
				await authorizeCanonicalDagDefinition(
					this.configuredAuthority(),
					{ tenantId: projectId, actorId: req.user.id },
					input.data,
				);
			const created = await createDurableDagExecution(
				coordinator,
				{ tenantId: projectId, actorId: req.user.id },
				key,
				input.data,
				encryptionKey,
			);
			res.status(created.deduplicated ? 200 : 201);
			return { ...created.result, deduplicated: created.deduplicated };
		} catch (error) {
			if (error instanceof CanonicalDagError) return this.canonicalFailure(error);
			if (error instanceof DagValidationError) throw new BadRequestError(error.message);
			if (error instanceof DagConflictError || error instanceof Nrj8nIdempotencyConflict) {
				throw new ConflictError(error.message, undefined, { code: error.code });
			}
			throw error;
		}
	}

	@Get('/projects/:projectId/durable-dag-workflow-runtime')
	@ProjectScope('project:update')
	async list(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		return await this.withAdmission(projectId, 'f01:read', res, async (db) => {
			const repo = new PostgresFeatureStateRepository<DurableDagPayload>(
				db,
				'nrj8n_core_f01_state_f01',
			);
			const rows = await repo.listByTenant(projectId, 50);
			return { entries: rows.map(publicExecution), limit: 50 };
		});
	}

	@Get('/projects/:projectId/durable-dag-workflow-runtime/:executionId')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('executionId') executionId: string,
	) {
		await this.requireProject(req, projectId);
		return await this.withAdmission(projectId, 'f01:read', res, async (db) => {
			const repo = new PostgresFeatureStateRepository<DurableDagPayload>(
				db,
				'nrj8n_core_f01_state_f01',
			);
			const row = await repo.findById(projectId, executionId);
			if (!row) throw new NotFoundError('Execution not found.');
			return publicExecution(row);
		});
	}
}

/** Versioned native API delegates to the one transactional DAG registry.
 * The existing REST path remains compatible; do not create parallel state. */
@RootLevelController('/api/v2/nrj8n/durable-dag-workflow-runtime')
export class Nrj8nDurableDagV2Controller {
	constructor(private readonly legacy: Nrj8nDurableDagController) {}

	@Post('/:projectId')
	@ProjectScope('project:update')
	async create(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		return await this.legacy.create(req, res, projectId);
	}

	@Get('/:projectId')
	@ProjectScope('project:update')
	async list(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		return await this.legacy.list(req, res, projectId);
	}

	@Get('/:projectId/:executionId')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('executionId') executionId: string,
	) {
		return await this.legacy.read(req, res, projectId, executionId);
	}

	@Post('/:projectId/canonical/dispatch')
	@ProjectScope('project:update')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.legacy.canonical(req, res, p, async (service, authority) => {
			if (!(await authority.canDispatchTenant(p)))
				throw new ForbiddenError('Canonical worker grant required.');
			return await service.dispatch(p);
		});
	}

	@Post('/:projectId/:executionId/refresh')
	@ProjectScope('project:update')
	async refresh(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('executionId') executionId: string,
	): Promise<unknown> {
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.legacy.canonical(
			req,
			res,
			p,
			async (service) => await service.refresh(p, executionId),
		);
	}

	private bearer(req: Request) {
		const match = req.get('Authorization')?.match(/^Bearer ([!-~]{32,8192})$/);
		if (!match) throw new ForbiddenError('Scoped canonical bridge credential required.');
		return match[1];
	}

	@Post('/bridge/plan/read', { skipAuth: true, ipRateLimit: true })
	async planRead(req: Request, res: Response): Promise<void> {
		const input = CanonicalDagSourceReadSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid canonical plan request.');
		const { principal, workflowId, request } = input.data,
			token = this.bearer(req);
		const result = await this.legacy.canonical(
			req,
			res,
			principal,
			async (service, authority) => {
				return authority.signSource(
					principal,
					workflowId,
					'plan/read',
					request,
					await service.planRead(principal, workflowId, request.executionId, request.revision),
				);
			},
			(authority) =>
				authority.authenticateSource(
					principal,
					{ workflowId, revisionDigest: request.revision },
					token,
				),
		);
		res.status(200).json(result);
	}

	@Post('/bridge/input/read', { skipAuth: true, ipRateLimit: true })
	async inputRead(req: Request, res: Response): Promise<void> {
		const input = CanonicalDagInputReadSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid canonical checkpoint request.');
		const { principal, workflowId, request } = input.data,
			token = this.bearer(req);
		const result = await this.legacy.canonical(
			req,
			res,
			principal,
			async (service, authority) => {
				const value = await service.inputRead(
					principal,
					workflowId,
					request.executionId,
					request.revision,
					request.inputRef,
					request.inputDigest,
				);
				return authority.signSource(principal, workflowId, 'input/read', request, value);
			},
			(authority) =>
				authority.authenticateSource(
					principal,
					{ workflowId, revisionDigest: request.revision },
					token,
				),
		);
		res.status(200).json(result);
	}

	@Get('/:projectId/:executionId/events')
	@ProjectScope('project:update')
	async events(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('executionId') executionId: string,
	): Promise<void> {
		// Authorize and look up the exact record before starting the stream.
		let snapshot = await this.legacy.read(req, res, projectId, executionId);
		res.status(200);
		res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
		res.setHeader('Cache-Control', 'no-store');
		res.setHeader('X-Accel-Buffering', 'no');
		res.flushHeaders();
		// A finite stream releases connections promptly; clients reconnect and
		// get the latest durable state, never an invented progress percentage.
		let previous = '';
		for (let attempt = 0; attempt < 5 && !res.destroyed; attempt++) {
			const value = JSON.stringify(snapshot);
			if (value !== previous) {
				res.write('id: ' + snapshot.version + '\nevent: dag-progress\ndata: ' + value + '\n\n');
				previous = value;
			}
			if (['completed', 'failed', 'cancelled'].includes(snapshot.status)) break;
			await sleep(1000);
			if (res.destroyed) break;
			try {
				snapshot = await this.legacy.read(req, res, projectId, executionId);
			} catch {
				break;
			}
		}
		if (!res.destroyed) res.end();
	}
}
