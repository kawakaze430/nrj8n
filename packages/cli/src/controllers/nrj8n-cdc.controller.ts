import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	type AuthenticatedRequest,
	type EntityManager,
} from '@n8n/db';
import { Get, Param, Post, ProjectScope, RootLevelController } from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Response } from 'express';
import { z } from 'zod';
import {
	ALLOWED_CDC_SOURCES,
	CdcIngestorError,
	ConfiguredCdcGateway,
	CreateCdcBatchSchema,
	UpdateCdcBatchSchema,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	captureCdcBatchTransaction,
	createNrj8nQueryExecutor,
	dispatchCdcIndex,
	readCdcStreamCursor,
	setCdcStreamPauseTransaction,
	SPOOFABLE_IDENTITY_HEADERS,
	validateCdcCursorPair,
	type CdcPrincipal,
	type SqlQueryExecutor,
} from 'n8n-core';
import { userHasScopes } from '@/permissions.ee/check-access';

const Stream = z
	.string()
	.min(1)
	.max(255)
	.regex(/^[A-Za-z0-9_.:-]+$/);
const Source = z.enum(ALLOWED_CDC_SOURCES);
@RootLevelController('/r03/v1/cdc')
export class Nrj8nCdcController {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
	) {}
	private async acl(manager: EntityManager, p: CdcPrincipal) {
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
		if (error instanceof CdcIngestorError) {
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
			throw new ConflictError(error.message, undefined, { code: error.code });
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError) throw new BadRequestError('Invalid CDC request.');
		throw error;
	}
	private key(req: AuthenticatedRequest) {
		const key = req.headers['idempotency-key'],
			n = req.rawHeaders.filter(
				(v, i) => i % 2 === 0 && v.toLowerCase() === 'idempotency-key',
			).length;
		if (typeof key !== 'string' || !key.trim() || Buffer.byteLength(key, 'utf8') > 256 || n !== 1)
			throw new BadRequestError('Exactly one valid Idempotency-Key required.');
		return key;
	}
	private async run(
		req: AuthenticatedRequest,
		res: Response,
		p: CdcPrincipal,
		work: (
			gateway: ConfiguredCdcGateway,
			db: SqlQueryExecutor,
			coordinator: Nrj8nMutationCoordinator,
		) => Promise<unknown>,
	) {
		for (const [header, value] of Object.entries(req.headers))
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === header.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		if (!this.source.isInitialized || this.source.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native CDC requires PostgreSQL.');
		if (!(await this.acl(this.source.manager, p)))
			throw new ForbiddenError('Native project permission denied.');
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
		let tx: ReturnType<DataSource['createQueryRunner']> | undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.config.tablePrefix,
			createRunner: () => {
				tx = source.createQueryRunner();
				return tx;
			},
		});
		let gateway: ConfiguredCdcGateway;
		try {
			gateway = new ConfiguredCdcGateway(
				process.env.NRJ8N_F52_GATEWAYS ?? '',
				p,
				(name) => process.env[name],
				async (actor) =>
					await this.acl(tx?.isTransactionActive ? tx.manager : source.manager, actor),
			);
		} catch {
			throw new ServiceUnavailableError(
				'Trusted CDC connector, ACL, DLP and index gateways are not configured.',
			);
		}
		try {
			const admission = await new PostgresTenantRateLimiter(db, {
				capacity: 60,
				refillPerSecond: 10,
			}).consume(p.tenantId, 'f52:native:' + p.actorId);
			if (!admission.allowed) {
				res.setHeader('Retry-After', String(admission.retryAfterSeconds));
				throw new TooManyRequestsError('CDC native request limit exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(gateway, db, coordinator);
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/capture')
	@ProjectScope('project:update')
	async capture(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const input = CreateCdcBatchSchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid source range.');
		try {
			validateCdcCursorPair(input.data.sourceType, input.data.fromCursor, input.data.toCursor);
		} catch {
			throw new BadRequestError('Invalid source cursor range.');
		}
		const p = { tenantId: projectId, actorId: req.user.id },
			key = this.key(req);
		return await this.run(
			req,
			res,
			p,
			async (gateway, _db, coordinator) =>
				await captureCdcBatchTransaction(
					coordinator,
					p,
					key,
					input.data,
					gateway.loadPage,
					gateway,
				),
		);
	}
	@Get('/:projectId/streams/:sourceType/:streamName')
	@ProjectScope('project:update')
	async cursor(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('sourceType') sourceType: string,
		@Param('streamName') streamName: string,
	): Promise<unknown> {
		const source = Source.safeParse(sourceType);
		if (!source.success || !Stream.safeParse(streamName).success)
			throw new BadRequestError('Invalid source stream.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.run(
			req,
			res,
			p,
			async (gateway, db) => await readCdcStreamCursor(db, p, source.data, streamName, gateway),
		);
	}
	@Post('/:projectId/streams/:sourceType/:streamName/pause')
	@ProjectScope('project:update')
	async pause(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('sourceType') sourceType: string,
		@Param('streamName') streamName: string,
	): Promise<unknown> {
		const source = Source.safeParse(sourceType),
			input = UpdateCdcBatchSchema.safeParse(req.body);
		if (!source.success || !Stream.safeParse(streamName).success || !input.success)
			throw new BadRequestError('Invalid stream control.');
		const p = { tenantId: projectId, actorId: req.user.id },
			key = this.key(req);
		return await this.run(
			req,
			res,
			p,
			async (gateway, _db, coordinator) =>
				await setCdcStreamPauseTransaction(
					coordinator,
					p,
					source.data,
					streamName,
					key,
					input.data,
					gateway,
				),
		);
	}
	@Post('/:projectId/dispatch')
	@ProjectScope('project:update')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!z.object({}).strict().safeParse(req.body).success)
			throw new BadRequestError('CDC dispatch takes no caller-supplied content.');
		return await this.run(req, res, p, async (gateway, db, coordinator) => {
			if (!(await gateway.authorizeWorker(p)))
				throw new ForbiddenError('Configured native index worker required.');
			return await dispatchCdcIndex(
				db,
				coordinator,
				p,
				gateway,
				gateway.loadContent,
				gateway.scrub,
				gateway.index,
			);
		});
	}
}
