import type { AuthenticatedRequest } from '@n8n/db';
import {
	Delete,
	Get,
	Param,
	Patch,
	Post,
	ProjectScope,
	RootLevelController,
} from '@n8n/decorators';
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
	CreateRebacPolicySchema,
	Nrj8nIdempotencyConflict,
	RebacPolicyError,
	RebacTargetSchema,
	SPOOFABLE_IDENTITY_HEADERS,
	UpdateRebacPolicySchema,
} from 'n8n-core';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';

import { Nrj8nRebacHost } from '@/services/nrj8n-rebac-host';

const Create = z.object({ schemaVersion: z.literal(1), policy: CreateRebacPolicySchema }).strict();
const Change = z.object({ schemaVersion: z.literal(1), change: UpdateRebacPolicySchema }).strict();
const Check = z.object({ schemaVersion: z.literal(1), target: RebacTargetSchema }).strict();
const Revoke = z
	.object({ schemaVersion: z.literal(1), version: z.number().int().min(1).max(2147483646) })
	.strict();
const Id = z.string().uuid();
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

const streams = new Map<string, number>();
function reserve(tenant: string, actor: string) {
	const keys = ['global', 'tenant:' + tenant, 'actor:' + tenant + ':' + actor],
		caps = [128, 16, 4];
	if (keys.some((key, i) => (streams.get(key) ?? 0) >= caps[i]))
		throw new TooManyRequestsError('Too many policy streams.');
	for (const key of keys) streams.set(key, (streams.get(key) ?? 0) + 1);
	let done = false;
	return () => {
		if (done) return;
		done = true;
		for (const key of keys) {
			const count = (streams.get(key) ?? 1) - 1;
			if (count <= 0) streams.delete(key);
			else streams.set(key, count);
		}
	};
}

@RootLevelController('/api/v2/nrj8n/r22-authzed-rebac-tenant-isolation')
export class Nrj8nRebacController {
	constructor(private readonly host: Nrj8nRebacHost) {}

	private fail(error: unknown): never {
		if (error instanceof RebacPolicyError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native authorization unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid policy request.');
		if (
			error instanceof BadRequestError ||
			error instanceof NotFoundError ||
			error instanceof ForbiddenError ||
			error instanceof TooManyRequestsError ||
			error instanceof ConflictError
		)
			throw error;
		throw new ServiceUnavailableError('Native authorization unavailable.');
	}
	private key(req: AuthenticatedRequest) {
		const value = req.headers['idempotency-key'];
		const count = req.rawHeaders.filter(
			(item, index) => index % 2 === 0 && item.toLowerCase() === 'idempotency-key',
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
	private async access(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		manage = false,
	) {
		for (const [header, value] of Object.entries(req.headers))
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			)
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		if (!this.host.ready)
			throw new RebacPolicyError('Native ReBAC requires PostgreSQL.', 503, 'REBAC_UNAVAILABLE');
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p, manage)))
			throw new ForbiddenError('Project policy access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f09:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('Policy rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, service: ctx.service };
	}
	private async readPolicy(
		service: ReturnType<Nrj8nRebacHost['context']>['service'],
		p: { tenantId: string; actorId: string },
		id: string,
	) {
		if (!Id.safeParse(id).success) throw new NotFoundError('Policy not found.');
		const row = await service.getById(p, id);
		if (!row) throw new NotFoundError('Policy not found.');
		return row;
	}
	@Post('/:projectId')
	@ProjectScope('project:manageMembers')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId, true),
				input = Create.parse(req.body);
			const made = await service.create(p, this.key(req), input.policy);
			res.status(made.deduplicated ? 200 : 201);
			return { schemaVersion: 1, ...made.result, deduplicated: made.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/check')
	@ProjectScope('project:read')
	async check(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Check.parse(req.body);
			const result = await service.check(p, input.target);
			if (result.degradedFallbackUsed) res.setHeader('X-Degraded-Fallback', 'true');
			return { schemaVersion: 1, ...result };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId')
	@ProjectScope('project:manageMembers')
	async list(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId, true),
				page = Page.parse(req.query);
			return { schemaVersion: 1, items: await service.list(p, page.limit, page.offset) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:id')
	@ProjectScope('project:manageMembers')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId, true);
			return { schemaVersion: 1, ...(await this.readPolicy(service, p, id)) };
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
			const { p, service } = await this.access(req, res, projectId, true),
				input = Change.parse(req.body);
			await this.readPolicy(service, p, id);
			const result = await service.update(p, id, this.key(req), input.change);
			if (!result) throw new NotFoundError('Policy not found.');
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Delete('/:projectId/:id')
	@ProjectScope('project:manageMembers')
	async revoke(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId, true),
				input = Revoke.parse(req.body);
			await this.readPolicy(service, p, id);
			const result = await service.remove(p, id, this.key(req), input.version);
			if (!result) throw new NotFoundError('Policy not found.');
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:id/progress')
	@ProjectScope('project:manageMembers')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId, true);
			await this.readPolicy(service, p, id);
			const release = reserve(projectId, p.actorId),
				abort = new AbortController();
			const authorized = async () => await this.host.authorizeUser(p, true);
			const readCurrent = async () => await this.readPolicy(service, p, id);
			const close = () => {
				abort.abort();
				release();
			};
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('X-Accel-Buffering', 'no');
			res.once('close', close);
			async function* frames() {
				const deadline = Date.now() + 5000;
				let version = 0;
				try {
					while (!abort.signal.aborted && Date.now() < deadline) {
						if (!(await authorized())) return;
						const row = await readCurrent();
						if (version !== row.version) {
							version = row.version;
							yield 'id: ' +
								version +
								'\nevent: policy\ndata: ' +
								JSON.stringify({ schemaVersion: 1, ...row }) +
								'\n\n';
						} else yield ': heartbeat\n\n';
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
