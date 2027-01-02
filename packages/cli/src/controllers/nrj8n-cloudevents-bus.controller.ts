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
	CloudEventsBusError,
	type CloudEventsBusPayload,
	CreateCloudEventPublishSchema,
	createNrj8nQueryExecutor,
	InstanceSettings,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PostgresFeatureStateRepository,
	PostgresTenantRateLimiter,
	publishCloudEventTransaction,
	readCloudEventInbox,
	SPOOFABLE_IDENTITY_HEADERS,
	type SqlQueryExecutor,
} from 'n8n-core';
import { createHmac } from 'node:crypto';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';

import { userHasScopes } from '@/permissions.ee/check-access';

type BusRow = NonNullable<
	Awaited<ReturnType<PostgresFeatureStateRepository<CloudEventsBusPayload>['findById']>>
>;

function publicEvent(row: BusRow) {
	return {
		id: row.id,
		eventId: row.payload.envelope.id,
		eventType: row.payload.envelope.type,
		targetChannel: row.payload.targetChannel,
		status: row.status,
		version: row.version,
		deliveryAttempts: row.payload.deliveryAttempts,
		maxDeliveryAttempts: row.payload.maxDeliveryAttempts,
		degradedFallbackUsed: row.payload.degradedFallbackUsed,
		createdAt: row.createdAt,
		updatedAt: row.updatedAt,
	};
}

@RestController('/nrj8n')
export class Nrj8nCloudEventsBusController {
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
			throw new ServiceUnavailableError('NRJ8N CloudEvents bus requires PostgreSQL.');
		}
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
			const limits =
				bucket === 'f02:stream'
					? { capacity: 5, refillPerSecond: 0.2 }
					: { capacity: 60, refillPerSecond: 1 };
			const decision = await new PostgresTenantRateLimiter(db, limits).consume(projectId, bucket);
			if (!decision.allowed) {
				res.setHeader('Retry-After', String(decision.retryAfterSeconds));
				throw new TooManyRequestsError('Project CloudEvents request rate exceeded.');
			}
		});
	}

	private async findEvent(projectId: string, jobId: string) {
		return await this.withExecutor(
			async (db) =>
				await new PostgresFeatureStateRepository<CloudEventsBusPayload>(
					db,
					'nrj8n_core_f02_state_f02',
				).findById(projectId, jobId),
		);
	}

	@Post('/projects/:projectId/cloudevents-cross-platform-bus')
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
		const input = CreateCloudEventPublishSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid CloudEvent publish request.');
		await this.admit(projectId, 'f02:write', res);
		const secret = createHmac('sha256', this.instanceSettings.encryptionKey)
			.update('nrj8n-cloudevents-signing-v1')
			.digest('hex');
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: this.dataSource.options.type,
			createRunner: () => this.dataSource.createQueryRunner(),
			tablePrefix: this.databaseConfig.tablePrefix,
		});
		try {
			const created = await publishCloudEventTransaction(
				coordinator,
				{ tenantId: projectId, actorId: req.user.id },
				key,
				input.data,
				secret,
			);
			res.status(created.deduplicated ? 200 : 201);
			return { ...created.result, deduplicated: created.deduplicated };
		} catch (error) {
			if (error instanceof CloudEventsBusError && error.statusCode === 400) {
				throw new BadRequestError(error.message);
			}
			if (
				error instanceof Nrj8nIdempotencyConflict ||
				(error instanceof CloudEventsBusError && error.statusCode === 409)
			) {
				throw new ConflictError(error.message, undefined, { code: error.code });
			}
			throw error;
		}
	}

	@Get('/projects/:projectId/cloudevents-cross-platform-bus')
	@ProjectScope('project:update')
	async list(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		await this.admit(projectId, 'f02:read', res);
		return await this.withExecutor(async (db) => {
			const repo = new PostgresFeatureStateRepository<CloudEventsBusPayload>(
				db,
				'nrj8n_core_f02_state_f02',
			);
			return { entries: (await repo.listByTenant(projectId, 50)).map(publicEvent), limit: 50 };
		});
	}

	@Get('/projects/:projectId/cloudevents-cross-platform-bus/inbox')
	@ProjectScope('project:update')
	async inbox(req: AuthenticatedRequest, res: Response, @Param('projectId') projectId: string) {
		await this.requireProject(req, projectId);
		await this.admit(projectId, 'f02:read', res);
		const cursor = req.query.after ?? '0';
		if (typeof cursor !== 'string' || !/^(0|[1-9]\d{0,18})$/.test(cursor) || BigInt(cursor)>9223372036854775807n)
			throw new BadRequestError('Invalid CloudEvents inbox cursor.');
		res.setHeader('Cache-Control','no-store');
		const secret=createHmac('sha256',this.instanceSettings.encryptionKey)
			.update('nrj8n-cloudevents-signing-v1').digest('hex');
		return await this.withExecutor(async db=>await readCloudEventInbox(db,projectId,secret,cursor));
	}

	@Get('/projects/:projectId/cloudevents-cross-platform-bus/:jobId')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('jobId') jobId: string,
	) {
		await this.requireProject(req, projectId);
		await this.admit(projectId, 'f02:read', res);
		const row = await this.findEvent(projectId, jobId);
		if (!row) throw new NotFoundError('Event not found.');
		return publicEvent(row);
	}

	@Get('/projects/:projectId/cloudevents-cross-platform-bus/:jobId/progress')
	@ProjectScope('project:update')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('jobId') jobId: string,
	) {
		await this.requireProject(req, projectId);
		await this.admit(projectId, 'f02:stream', res);
		const first = await this.findEvent(projectId, jobId);
		if (!first) throw new NotFoundError('Event not found.');
		res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
		res.setHeader('Cache-Control', 'no-store');
		res.setHeader('X-Accel-Buffering', 'no');
		const abort = new AbortController();
		const close = () => abort.abort();
		res.once('close', close);
		const findEvent = async () => await this.findEvent(projectId, jobId);
		async function* frames() {
			let row: BusRow | null = first;
			let version = 0;
			try {
				for (let i = 0; i < 15 && !abort.signal.aborted; i += 1) {
					// Re-evaluate native project scope before every emitted frame.
					if (!(await userHasScopes(req.user, ['project:update'], false, { projectId }))) return;
					if (!row) return;
					if (row.version !== version) {
						version = row.version;
						yield `id: ${row.version}\nevent: progress\ndata: ${JSON.stringify(publicEvent(row))}\n\n`;
					}
					if (['delivered', 'acknowledged', 'dead_lettered'].includes(row.status)) return;
					if (i === 14) return;
					await sleep(1000, undefined, { signal: abort.signal });
					row = await findEvent();
				}
			} catch (error) {
				if (!abort.signal.aborted) throw error;
			} finally {
				res.off('close', close);
			}
		}
		return Readable.from(frames());
	}
}
