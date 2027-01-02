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
import { Readable } from 'node:stream';
import {
	CreateEdgeCachePolicySchema,
	UpdateEdgeCachePolicySchema,
	EdgeCachingError,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { z } from 'zod';

import { Nrj8nEdgeCacheHost } from '@/services/nrj8n-edge-cache-host';

const Create = z
	.object({ schemaVersion: z.literal(1), policy: CreateEdgeCachePolicySchema })
	.strict();
const Change = z
	.object({ schemaVersion: z.literal(1), policy: UpdateEdgeCachePolicySchema })
	.strict();
const Read = z
	.object({ schemaVersion: z.literal(1), requestRef: z.string().regex(/^[A-Za-z0-9_.:-]{1,160}$/) })
	.strict();
const Query = z.object({ requestRef: z.string().regex(/^[A-Za-z0-9_.:-]{1,160}$/) }).strict();
const Benchmark = z
	.object({
		schemaVersion: z.literal(1),
		requestRef: z.string().regex(/^[A-Za-z0-9_.:-]{1,160}$/),
		samples: z.number().int().min(20).max(100),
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
const Id = z.string().uuid();
@RootLevelController('/api/v2/nrj8n/edge-caching-streaming-latency-optimization')
export class Nrj8nEdgeCacheController {
	private readonly streams = new Map<string, number>();
	constructor(private readonly host: Nrj8nEdgeCacheHost) {}
	private fail(error: unknown): never {
		if (error instanceof EdgeCachingError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native edge cache unavailable.');
		}
		if (
			typeof error === 'object' &&
			error !== null &&
			'code' in error &&
			String(error.code) === '23505'
		)
			throw new ConflictError('Edge route already registered.');
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid edge cache request.');
		if (
			error instanceof ForbiddenError ||
			error instanceof BadRequestError ||
			error instanceof NotFoundError ||
			error instanceof ConflictError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native edge cache unavailable.');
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
			throw new EdgeCachingError(503, 'EDGE_UNAVAILABLE', 'Native edge cache requires PostgreSQL.');
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p)))
			throw new ForbiddenError('Project cache access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f21:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('edge cache rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, ...ctx };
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
				result = await service.create(p, this.key(req), input.policy);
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
			const { p, service, routes } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			return {
				schemaVersion: 1,
				routes,
				items: await service.list(p, projectId, page.limit, page.offset),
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
	async update(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Change.parse(req.body),
				result = await service.update(p, Id.parse(id), this.key(req), input.policy);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/:id/execute')
	@ProjectScope('project:read')
	async execute(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const abort = new AbortController(),
			close = () => abort.abort();
		res.once('close', close);
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Read.parse(req.body);
			return {
				schemaVersion: 1,
				...(await service.execute(p, Id.parse(id), { requestRef: input.requestRef }, abort.signal)),
			};
		} catch (error) {
			return this.fail(error);
		} finally {
			res.off('close', close);
		}
	}
	@Post('/:projectId/:id/benchmark')
	@ProjectScope('project:manageMembers')
	async benchmark(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		const abort = new AbortController(),
			close = () => abort.abort();
		res.once('close', close);
		try {
			const { p, service, benchmarkRate } = await this.access(req, res, projectId),
				input = Benchmark.parse(req.body);
			const rate = await benchmarkRate.consume(projectId, 'f21-benchmark:' + p.actorId);
			if (!rate.allowed) {
				res.setHeader('Retry-After', String(rate.retryAfterSeconds));
				throw new TooManyRequestsError('Benchmark rate exceeded.');
			}
			const result = await service.benchmark(
				p,
				Id.parse(id),
				this.key(req),
				{ requestRef: input.requestRef, samples: input.samples },
				abort.signal,
			);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		} finally {
			res.off('close', close);
		}
	}
	@Get('/:projectId/:id/stream')
	@ProjectScope('project:read')
	async stream(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<Readable> {
		const { p, service } = await this.access(req, res, projectId),
			parsed = Query.safeParse(req.query),
			parsedId = Id.safeParse(id),
			key = projectId + ':' + p.actorId;
		if (!parsed.success || !parsedId.success)
			throw new BadRequestError('Invalid edge stream request.');
		const input = parsed.data;
		const count = this.streams.get(key) ?? 0;
		if (count >= 2 || Array.from(this.streams.values()).reduce((a, b) => a + b, 0) >= 64)
			throw new TooManyRequestsError('Edge stream capacity exceeded.');
		this.streams.set(key, count + 1);
		const abort = new AbortController();
		let released = false;
		const release = () => {
			if (released) return;
			released = true;
			const left = (this.streams.get(key) ?? 1) - 1;
			if (left <= 0) this.streams.delete(key);
			else this.streams.set(key, left);
		};
		const close = () => {
			abort.abort();
			release();
		};
		res.once('close', close);
		const iterator = service.stream(p, parsedId.data, input, abort.signal);
		try {
			// Authorize and obtain the first bounded frame before opening HTTP SSE.
			const first = await iterator.next();
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('Cache-Control', 'no-store');
			res.setHeader('X-Accel-Buffering', 'no');
			res.setHeader('X-Content-Type-Options', 'nosniff');
			async function* frames() {
				try {
					if (!first.done) yield first.value;
					for await (const frame of iterator) {
						if (abort.signal.aborted) break;
						yield frame;
					}
				} catch {
					if (!abort.signal.aborted) abort.abort();
				} finally {
					try {
						await iterator.return(undefined);
					} finally {
						res.off('close', close);
						release();
					}
				}
			}
			return Readable.from(frames(), { objectMode: false, highWaterMark: 16384 });
		} catch (error) {
			abort.abort();
			try {
				await iterator.return(undefined);
			} finally {
				res.off('close', close);
				release();
			}
			return this.fail(error);
		}
	}
}
