import type { AuthenticatedRequest } from '@n8n/db';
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
import {
	CreateSearchIndexSchema,
	QueryHybridSearchSchema,
	HybridSearchError,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';

import { Nrj8nHybridSearchHost } from '@/services/nrj8n-hybrid-search-host';

const Register = z
	.object({ schemaVersion: z.literal(1), document: CreateSearchIndexSchema })
	.strict();
const Query = z.object({ schemaVersion: z.literal(1), search: QueryHybridSearchSchema }).strict();
const Id = z.string().regex(/^[a-f0-9]{64}$/);
const Page = z
	.object({
		indexName: z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
		limit: z
			.string()
			.regex(/^[1-9][0-9]?$/)
			.transform(Number)
			.pipe(z.number().max(25))
			.optional(),
		offset: z
			.string()
			.regex(/^(?:0|[1-9][0-9]{0,6})$/)
			.transform(Number)
			.pipe(z.number().max(1000000))
			.optional(),
	})
	.strict();
const streams = new Map<string, number>();
function reserve(tenant: string, actor: string) {
	const keys = ['global', 'project:' + tenant, 'actor:' + tenant + ':' + actor],
		caps = [128, 16, 4];
	if (keys.some((key, i) => (streams.get(key) ?? 0) >= caps[i]))
		throw new TooManyRequestsError('Too many search streams.');
	for (const key of keys) streams.set(key, (streams.get(key) ?? 0) + 1);
	let done = false;
	return () => {
		if (done) return;
		done = true;
		for (const key of keys) {
			const n = (streams.get(key) ?? 1) - 1;
			if (n <= 0) streams.delete(key);
			else streams.set(key, n);
		}
	};
}

@RootLevelController('/api/v2/nrj8n/r24-hybrid-lexical-vector-search-adapter')
export class Nrj8nHybridSearchController {
	constructor(private readonly host: Nrj8nHybridSearchHost) {}
	private fail(error: unknown): never {
		if (error instanceof HybridSearchError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			if (error.statusCode === 429) throw new TooManyRequestsError(error.message);
			throw new ServiceUnavailableError('Native search unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid search request or provider evidence.');
		if (
			error instanceof ForbiddenError ||
			error instanceof NotFoundError ||
			error instanceof BadRequestError ||
			error instanceof ConflictError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native search unavailable.');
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
			throw new HybridSearchError(
				503,
				'SEARCH_AUTHORITY_UNAVAILABLE',
				'Native search requires PostgreSQL.',
			);
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p)))
			throw new ForbiddenError('Project search access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f14:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('Search rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, service: ctx.service };
	}
	private async own(
		service: ReturnType<Nrj8nHybridSearchHost['context']>['service'],
		p: { tenantId: string; actorId: string },
		id: string,
	) {
		if (!Id.safeParse(id).success) throw new NotFoundError('Search document not found.');
		const row = await service.getById(p, id);
		if (!row) throw new NotFoundError('Search document not found.');
		return row;
	}
	@Post('/:projectId/index')
	@ProjectScope('project:manageMembers')
	async index(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Register.parse(req.body);
			const row = await service.create(p, this.key(req), input.document);
			res.status(row.status === 'indexed' ? 200 : 202);
			return { schemaVersion: 1, ...row };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/query')
	@ProjectScope('project:read')
	async search(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Query.parse(req.body);
			const result = await service.query(p, input.search);
			if (result.degradedFallbackUsed) res.setHeader('X-Degraded-Fallback', 'true');
			return { schemaVersion: 1, ...result };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/index')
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
				items: await service.list(p, page.indexName, page.limit, page.offset),
			};
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/index/:id')
	@ProjectScope('project:read')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			return { schemaVersion: 1, ...(await this.own(service, p, id)) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/index/:id/progress')
	@ProjectScope('project:read')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			await this.own(service, p, id);
			const release = reserve(projectId, p.actorId),
				abort = new AbortController();
			const readCurrent = async () => await this.own(service, p, id);
			const close = () => {
				abort.abort();
				release();
			};
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('X-Accel-Buffering', 'no');
			res.once('close', close);
			async function* frames() {
				const deadline = Date.now() + 15000;
				let version = 0;
				try {
					while (!abort.signal.aborted && Date.now() < deadline) {
						const row = await readCurrent();
						if (row.version !== version) {
							version = row.version;
							yield 'id: ' +
								version +
								'\nevent: progress\ndata: ' +
								JSON.stringify({ schemaVersion: 1, ...row }) +
								'\n\n';
						} else yield ': heartbeat\n\n';
						if (row.status === 'indexed') return;
						await sleep(1000, undefined, { signal: abort.signal });
					}
				} catch {
					return;
				} finally {
					res.off('close', close);
					release();
				}
			}
			return Readable.from(frames());
		} catch (error) {
			return this.fail(error);
		}
	}
}
