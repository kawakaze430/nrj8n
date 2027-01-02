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
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';
import {
	AutoscalingValidationError,
	CreateAutoscalingPolicySchema,
	UpdateAutoscalingPolicySchema,
	type KubernetesQueueAutoscaler,
	type QueueModeAutoscalingService,
	Nrj8nIdempotencyConflict,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { Nrj8nQueueAutoscalingHost } from '@/scaling/nrj8n-queue-autoscaling-host';

type Principal = { tenantId: string; actorId: string };
const Id = z.string().uuid();
const streams = new Map<string, number>();
function reserveStream(project: string, actor: string) {
	const keys = ['tenant:' + project, 'actor:' + project + ':' + actor],
		limits = [32, 4];
	if (keys.some((k, i) => (streams.get(k) ?? 0) >= limits[i]))
		throw new TooManyRequestsError('Too many autoscaling progress streams.');
	for (const k of keys) streams.set(k, (streams.get(k) ?? 0) + 1);
	let released = false;
	return () => {
		if (released) return;
		released = true;
		for (const k of keys) {
			const n = (streams.get(k) ?? 1) - 1;
			if (n === 0) streams.delete(k);
			else streams.set(k, n);
		}
	};
}
function validId(id: string) {
	if (!Id.safeParse(id).success) throw new BadRequestError('Invalid scaling policy or intent ID.');
	return id;
}
@RootLevelController('/api/v2/nrj8n/queue-mode-worker-autoscaling')
export class Nrj8nQueueAutoscalingController {
	constructor(private readonly host: Nrj8nQueueAutoscalingHost) {}
	private fail(error: unknown): never {
		if (error instanceof AutoscalingValidationError) {
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode >= 500) throw new ServiceUnavailableError(error.message);
			throw new ConflictError(error.message, undefined, { code: error.code });
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid autoscaling policy.');
		throw error;
	}
	private key(req: AuthenticatedRequest) {
		const k = req.headers['idempotency-key'],
			count = req.rawHeaders.filter(
				(v, i) => i % 2 === 0 && v.toLowerCase() === 'idempotency-key',
			).length;
		if (typeof k !== 'string' || !k.trim() || Buffer.byteLength(k, 'utf8') > 256 || count !== 1)
			throw new BadRequestError('Exactly one valid Idempotency-Key required.');
		return k;
	}
	private async run(
		req: AuthenticatedRequest,
		res: Response,
		p: Principal,
		work: (
			service: QueueModeAutoscalingService,
			provider: KubernetesQueueAutoscaler,
		) => Promise<unknown>,
	) {
		for (const [header, value] of Object.entries(req.headers))
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === header.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		if (!this.host.ready)
			throw new ServiceUnavailableError('Native queue autoscaling requires PostgreSQL.');
		if (!(await this.host.authorizeProject(p)))
			throw new ForbiddenError('Native project access denied.');
		try {
			const { service, provider, db } = this.host.context(p);
			const rate = await new PostgresTenantRateLimiter(db, {
				capacity: 60,
				refillPerSecond: 2,
			}).consume(p.tenantId, 'f06:' + p.actorId);
			if (!rate.allowed) {
				res.setHeader('Retry-After', String(rate.retryAfterSeconds));
				throw new TooManyRequestsError('Autoscaling rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(service, provider);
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
		const after = (req.query as Record<string, unknown>).after;
		if (
			after !== undefined &&
			(typeof after !== 'string' || !/^jobs-[A-Za-z0-9][A-Za-z0-9_-]{0,57}$/.test(after))
		)
			throw new BadRequestError('Invalid queue cursor.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.run(req, res, p, async (service, provider) => {
			const page = await provider.visibleQueues(p, typeof after === 'string' ? after : undefined),
				items = [];
			for (const queueName of page.queues)
				items.push({ queueName, policy: await service.findByQueue(p, queueName) });
			return { items, nextCursor: page.nextCursor };
		});
	}
	@Post('/:projectId')
	@ProjectScope('project:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const input = CreateAutoscalingPolicySchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid bounded queue policy.');
		const p = { tenantId: projectId, actorId: req.user.id },
			key = this.key(req);
		return await this.run(req, res, p, async (s) => await s.create(p, key, input.data));
	}
	@Get('/:projectId/:id')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validId(id);
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.run(req, res, p, async (s) => {
			const data = await s.snapshot(p, id);
			if (!data) throw new NotFoundError('Queue policy not found.');
			return data;
		});
	}
	@Patch('/:projectId/:id')
	@ProjectScope('project:update')
	async update(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validId(id);
		const input = UpdateAutoscalingPolicySchema.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid queue policy update.');
		const p = { tenantId: projectId, actorId: req.user.id },
			key = this.key(req);
		return await this.run(req, res, p, async (s) => {
			const data = await s.update(p, id, key, input.data);
			if (!data) throw new NotFoundError('Queue policy not found.');
			return data;
		});
	}
	@Post('/:projectId/:id/reconcile')
	@ProjectScope('project:update')
	async reconcile(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validId(id);
		const input = z
			.object({ version: z.number().int().min(1).max(2147483646) })
			.strict()
			.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Current queue policy version required.');
		const p = { tenantId: projectId, actorId: req.user.id },
			key = this.key(req);
		return await this.run(req, res, p, async (s) => {
			const data = await s.reconcile(p, id, key, input.data.version);
			if (!data) throw new NotFoundError('Queue policy not found.');
			return data;
		});
	}
	@Post('/:projectId/intents/:id/dispatch')
	@ProjectScope('project:update')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validId(id);
		if (!z.object({}).strict().safeParse(req.body).success)
			throw new BadRequestError('Dispatch accepts only the persisted intent ID.');
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.run(req, res, p, async (s, provider) => await s.dispatch(p, id, provider));
	}
	@Get('/:projectId/:id/progress')
	@ProjectScope('project:update')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validId(id);
		const p = { tenantId: projectId, actorId: req.user.id };
		return await this.run(req, res, p, async (s) => {
			const first = await s.snapshot(p, id);
			if (!first) throw new NotFoundError('Queue policy not found.');
			const release = reserveStream(projectId, p.actorId),
				abort = new AbortController(),
				close = () => {
					abort.abort();
					release();
				};
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('X-Accel-Buffering', 'no');
			res.once('close', close);
			async function* frames() {
				const deadline = Date.now() + 15000;
				let previous = '';
				try {
					while (Date.now() < deadline && !abort.signal.aborted) {
						const current = await s.snapshot(p, id);
						if (!current) return;
						const value = JSON.stringify(current);
						if (value !== previous) {
							previous = value;
							yield 'id: ' + current.version + '\nevent: progress\ndata: ' + value + '\n\n';
						} else yield ': heartbeat\n\n';
						await sleep(1000, undefined, { signal: abort.signal });
					}
				} catch (error) {
					if (!abort.signal.aborted) throw error;
				} finally {
					res.off('close', close);
					release();
				}
			}
			return Readable.from(frames());
		});
	}
}
