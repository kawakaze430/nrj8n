import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import { Get, Param, Post, ProjectScope, RestController } from '@n8n/decorators';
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
	AgentHandoffError,
	AgentHandoffService,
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
