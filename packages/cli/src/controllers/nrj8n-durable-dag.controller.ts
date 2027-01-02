import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import { Get, Param, Post, ProjectScope, RestController, RootLevelController } from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Response } from 'express';
import {
	createDurableDagExecution,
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
		const encryptionKey = createHmac('sha256', this.instanceSettings.encryptionKey)
			.update('nrj8n-durable-dag-v1')
			.digest('hex');
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: this.dataSource.options.type,
			createRunner: () => this.dataSource.createQueryRunner(),
			tablePrefix: this.databaseConfig.tablePrefix,
		});
		try {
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
