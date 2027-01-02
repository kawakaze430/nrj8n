import type { AuthenticatedRequest } from '@n8n/db';
import { Get, Param, Patch, Post, ProjectScope, RootLevelController } from '@n8n/decorators';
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
	CreateStoragePartitionSchema,
	UpdateStoragePartitionSchema,
	AppendStorageRecordSchema,
	StartStorageBackupSchema,
	StoragePartitionError,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { z } from 'zod';

import { Nrj8nStoragePartitionHost } from '@/services/nrj8n-storage-partition-host';

const Create = z
	.object({ schemaVersion: z.literal(1), dataset: CreateStoragePartitionSchema })
	.strict();
const Update = z
	.object({ schemaVersion: z.literal(1), policy: UpdateStoragePartitionSchema })
	.strict();
const Append = z
	.object({ schemaVersion: z.literal(1), record: AppendStorageRecordSchema })
	.strict();
const Backup = z.object({ schemaVersion: z.literal(1), range: StartStorageBackupSchema }).strict();
const Provision = z
	.object({
		schemaVersion: z.literal(1),
		month: z.string().regex(/^20[0-9]{2}-(0[1-9]|1[0-2])-01$/),
	})
	.strict();
const Page = z
	.object({
		limit: z
			.string()
			.regex(/^[1-9][0-9]{0,2}$/)
			.transform(Number)
			.pipe(z.number().max(100))
			.optional(),
		offset: z
			.string()
			.regex(/^(?:0|[1-9][0-9]{0,6})$/)
			.transform(Number)
			.pipe(z.number().max(1000000))
			.optional(),
	})
	.strict();
const Id = z
	.string()
	.uuid()
	.refine((v) => v === v.toLowerCase());
@RootLevelController('/api/v2/nrj8n/postgres-object-store-partitioning-backup')
export class Nrj8nStoragePartitionController {
	constructor(private readonly host: Nrj8nStoragePartitionHost) {}
	private fail(error: unknown): never {
		if (error instanceof StoragePartitionError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native storage unavailable.');
		}
		if (
			typeof error === 'object' &&
			error !== null &&
			'code' in error &&
			['23505', '23503'].includes(String(error.code))
		)
			throw new ConflictError('Storage identity or policy conflict.');
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid storage request.');
		if (
			error instanceof ForbiddenError ||
			error instanceof BadRequestError ||
			error instanceof NotFoundError ||
			error instanceof ConflictError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native storage unavailable.');
	}
	private key(req: AuthenticatedRequest) {
		const value = req.headers['idempotency-key'],
			count = req.rawHeaders.filter(
				(item, i) => i % 2 === 0 && item.toLowerCase() === 'idempotency-key',
			).length;
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			Buffer.byteLength(value, 'utf8') > 255 ||
			value.includes('\0') ||
			count !== 1
		)
			throw new BadRequestError('Exactly one Idempotency-Key required.');
		return value;
	}
	private async access(req: AuthenticatedRequest, res: Response, projectId: string) {
		for (const [header, value] of Object.entries(req.headers))
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			)
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		if (!this.host.ready)
			throw new StoragePartitionError(
				503,
				'STORAGE_UNAVAILABLE',
				'Native storage requires PostgreSQL.',
			);
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p)))
			throw new ForbiddenError('Project storage access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f17:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('storage rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, service: ctx.service };
	}
	@Post('/:projectId')
	@ProjectScope('project:manageMembers')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Create.parse(req.body),
				result = await service.create(p, this.key(req), input.dataset);
			res.status(result.deduplicated ? 200 : 201);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId')
	@ProjectScope('project:read')
	async list(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			return {
				schemaVersion: 1,
				items: await service.listCatalogs(p, projectId, page.limit, page.offset),
			};
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:datasetId')
	@ProjectScope('project:read')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('datasetId') datasetId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			return { schemaVersion: 1, ...(await service.getCatalog(p, Id.parse(datasetId))) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Patch('/:projectId/:datasetId')
	@ProjectScope('project:manageMembers')
	async policy(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('datasetId') datasetId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Update.parse(req.body),
				result = await service.update(p, Id.parse(datasetId), this.key(req), input.policy);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/:datasetId/records')
	@ProjectScope('project:manageMembers')
	async append(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('datasetId') datasetId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Append.parse(req.body),
				result = await service.append(p, Id.parse(datasetId), this.key(req), input.record);
			res.status(result.deduplicated || result.result.duplicate ? 200 : 201);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:datasetId/records/:month/:id')
	@ProjectScope('project:read')
	async record(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('datasetId') datasetId: string,
		@Param('month') month: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			return {
				schemaVersion: 1,
				...(await service.getById(p, Id.parse(datasetId), month, Id.parse(id))),
			};
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/:datasetId/backups')
	@ProjectScope('project:manageMembers')
	async backup(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('datasetId') datasetId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Backup.parse(req.body),
				result = await service.createBackup(p, Id.parse(datasetId), this.key(req), input.range);
			res.status(result.deduplicated ? 200 : 201);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:datasetId/backups')
	@ProjectScope('project:read')
	async backups(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('datasetId') datasetId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			return {
				schemaVersion: 1,
				items: await service.listBackups(p, Id.parse(datasetId), page.limit, page.offset),
			};
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/backups/:id/status')
	@ProjectScope('project:read')
	async status(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			return { schemaVersion: 1, ...(await service.backupStatus(p, Id.parse(id))) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/backups/:id/manifest')
	@ProjectScope('project:manageMembers')
	async manifest(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			return { schemaVersion: 1, ...(await service.readBackup(p, Id.parse(id))) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/backups/:id/restore')
	@ProjectScope('project:manageMembers')
	async restore(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				result = await service.restoreBackup(p, Id.parse(id), this.key(req), req.body);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/worker/provision')
	@ProjectScope('project:manageMembers')
	async provision(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Provision.parse(req.body);
			return { schemaVersion: 1, ...(await service.provisionMonth(p, input.month)).result };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/worker/dispatch')
	@ProjectScope('project:manageMembers')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			z.object({ schemaVersion: z.literal(1) })
				.strict()
				.parse(req.body);
			return { schemaVersion: 1, delivery: await service.dispatchBackup(p) };
		} catch (error) {
			return this.fail(error);
		}
	}
}
