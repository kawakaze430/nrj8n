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
	CreateFrozenSdkContractSchema,
	UpdateFrozenSdkContractSchema,
	FrozenSdkError,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { z } from 'zod';

import { Nrj8nFrozenSdkHost } from '@/services/nrj8n-frozen-sdk-host';

const Capture = z
	.object({ schemaVersion: z.literal(1), contract: CreateFrozenSdkContractSchema })
	.strict();
const Change = z
	.object({ schemaVersion: z.literal(1), change: UpdateFrozenSdkContractSchema })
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
const Id = z.string().uuid();
@RootLevelController('/api/v2/nrj8n/frozen-v1-0-openapi-grpc-typed-client-sdks')
export class Nrj8nFrozenSdkController {
	constructor(private readonly host: Nrj8nFrozenSdkHost) {}
	private fail(error: unknown): never {
		if (error instanceof FrozenSdkError) {
			if (error.statusCode === 400 || error.statusCode === 422)
				throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native SDK registry unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid SDK registry request.');
		if (
			error instanceof ForbiddenError ||
			error instanceof BadRequestError ||
			error instanceof NotFoundError ||
			error instanceof ConflictError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native SDK registry unavailable.');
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
			throw new FrozenSdkError(503, 'SDK_UNAVAILABLE', 'Native SDK registry requires PostgreSQL.');
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p))) throw new ForbiddenError('Project SDK access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f16:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('SDK registry rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, registry: ctx.registry };
	}
	@Post('/:projectId')
	@ProjectScope('project:manageMembers')
	async publish(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, registry } = await this.access(req, res, projectId),
				input = Capture.parse(req.body),
				result = await registry.publish(p, this.key(req), input.contract);
			res.status(result.deduplicated ? 200 : 201);
			return { schemaVersion: 1, ...result };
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
			const { p, registry } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			return { schemaVersion: 1, items: await registry.list(p, page.limit, page.offset) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:id')
	@ProjectScope('project:read')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, registry } = await this.access(req, res, projectId);
			return { schemaVersion: 1, record: await registry.read(p, Id.parse(id)) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:id/artifact')
	@ProjectScope('project:read')
	async artifact(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<void> {
		try {
			const { p, registry } = await this.access(req, res, projectId),
				format = z
					.object({ format: z.enum(['schema', 'typescript']).default('schema') })
					.strict()
					.parse(req.query).format,
				result = await registry.artifact(p, Id.parse(id), format);
			res.setHeader('Content-Type', result.mediaType);
			res.setHeader('Content-Disposition', 'attachment; filename="' + result.filename + '"');
			res.setHeader('X-Content-Type-Options', 'nosniff');
			res.setHeader('X-Artifact-SHA256', result.sha256);
			res.send(result.body);
		} catch (error) {
			this.fail(error);
		}
	}
	@Patch('/:projectId/:id')
	@ProjectScope('project:manageMembers')
	async change(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, registry } = await this.access(req, res, projectId),
				input = Change.parse(req.body);
			return {
				schemaVersion: 1,
				...(await registry.change(p, Id.parse(id), this.key(req), input.change)),
			};
		} catch (error) {
			return this.fail(error);
		}
	}
}
