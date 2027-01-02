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
	CreateAiRouteSchema,
	DlpGuardrailError,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
	UpdateAiRouteSchema,
} from 'n8n-core';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';

import { Nrj8nAiRouterHost } from '@/services/nrj8n-ai-router-host';

const Create = z.object({ schemaVersion: z.literal(1), route: CreateAiRouteSchema }).strict();
const Change = z.object({ schemaVersion: z.literal(1), change: UpdateAiRouteSchema }).strict();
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
const streams = new Map<string, number>();
function reserve(tenant: string, actor: string) {
	const keys = ['global', 'project:' + tenant, 'actor:' + tenant + ':' + actor],
		caps = [128, 16, 4];
	if (keys.some((key, i) => (streams.get(key) ?? 0) >= caps[i]))
		throw new TooManyRequestsError('Too many AI route streams.');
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
@RootLevelController('/api/v2/nrj8n/r38-unified-ai-router-dlp-guardrails')
export class Nrj8nAiRouterController {
	constructor(private readonly host: Nrj8nAiRouterHost) {}
	private fail(error: unknown): never {
		if (error instanceof DlpGuardrailError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Guarded AI unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid AI route request.');
		if (
			error instanceof BadRequestError ||
			error instanceof ForbiddenError ||
			error instanceof NotFoundError ||
			error instanceof TooManyRequestsError ||
			error instanceof ConflictError
		)
			throw error;
		throw new ServiceUnavailableError('Guarded AI unavailable.');
	}
	private key(req: AuthenticatedRequest) {
		const value = req.headers['idempotency-key'];
		const duplicates = req.rawHeaders.filter(
			(item, index) => index % 2 === 0 && item.toLowerCase() === 'idempotency-key',
		).length;
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			Buffer.byteLength(value, 'utf8') > 255 ||
			value.includes('\0') ||
			duplicates !== 1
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
			throw new DlpGuardrailError(
				503,
				'AI_AUTHORITY_UNAVAILABLE',
				'Native guarded AI requires PostgreSQL.',
			);
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p)))
			throw new ForbiddenError('Project AI route access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f10:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('AI route rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, service: ctx.service };
	}
	private async own(
		service: ReturnType<Nrj8nAiRouterHost['context']>['service'],
		p: { tenantId: string; actorId: string },
		id: string,
	) {
		if (!Id.safeParse(id).success) throw new NotFoundError('AI route not found.');
		const row = await service.getById(p, id);
		if (!row) throw new NotFoundError('AI route not found.');
		return row;
	}
	@Post('/:projectId')
	@ProjectScope('project:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Create.parse(req.body);
			const made = await service.create(p, this.key(req), input.route);
			res.status(made.deduplicated ? 200 : made.result.status === 'queued' ? 202 : 201);
			return { schemaVersion: 1, ...made.result, deduplicated: made.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId')
	@ProjectScope('project:update')
	async list(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			return { schemaVersion: 1, items: await service.listOwn(p, page.limit, page.offset) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:id')
	@ProjectScope('project:update')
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
	@Patch('/:projectId/:id')
	@ProjectScope('project:update')
	async cancel(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Change.parse(req.body);
			await this.own(service, p, id);
			const result = await service.update(p, id, this.key(req), input.change);
			if (!result) throw new NotFoundError('AI route not found.');
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:id/output')
	@ProjectScope('project:update')
	async output(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			await this.own(service, p, id);
			const data = await service.readOutput(p, id);
			try {
				return {
					schemaVersion: 1,
					guardedOutput: new TextDecoder('utf-8', { fatal: true }).decode(data),
				};
			} finally {
				data.fill(0);
			}
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:id/progress')
	@ProjectScope('project:update')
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
						if (row.status !== 'queued') return;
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
