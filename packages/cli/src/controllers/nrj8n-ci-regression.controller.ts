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
	CreateCiSuiteRunSchema,
	UpdateCiSuiteRunSchema,
	CiRegressionError,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { z } from 'zod';

import { Nrj8nCiRegressionHost } from '@/services/nrj8n-ci-regression-host';

const Capture = z.object({ schemaVersion: z.literal(1), run: CreateCiSuiteRunSchema }).strict();
const Archive = z.object({ schemaVersion: z.literal(1), change: UpdateCiSuiteRunSchema }).strict();
const Page = z
	.object({
		repositoryRef: z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/),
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
@RootLevelController('/api/v2/nrj8n/automated-contract-load-regression-ci-suite')
export class Nrj8nCiRegressionController {
	constructor(private readonly host: Nrj8nCiRegressionHost) {}
	private fail(error: unknown): never {
		if (error instanceof CiRegressionError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native CI evidence unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid CI evidence request.');
		if (
			error instanceof ForbiddenError ||
			error instanceof BadRequestError ||
			error instanceof NotFoundError ||
			error instanceof ConflictError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native CI evidence unavailable.');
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
			throw new CiRegressionError(
				503,
				'CI_AUTHORITY_UNAVAILABLE',
				'Native CI evidence requires PostgreSQL.',
			);
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p))) throw new ForbiddenError('Project CI access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f15:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('CI evidence rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, service: ctx.service };
	}
	@Post('/:projectId')
	@ProjectScope('project:manageMembers')
	async capture(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Capture.parse(req.body);
			const result = await service.create(p, this.key(req), input.run);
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
				items: await service.list(p, page.repositoryRef, page.limit, page.offset),
			};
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
			const { p, service } = await this.access(req, res, projectId);
			return { schemaVersion: 1, ...(await service.getById(p, Id.parse(id))) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Patch('/:projectId/:id')
	@ProjectScope('project:manageMembers')
	async archive(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Archive.parse(req.body);
			const result = await service.update(p, Id.parse(id), this.key(req), input.change);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
}
