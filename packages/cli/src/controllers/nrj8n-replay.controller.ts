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
	Nrj8nIdempotencyConflict,
	ReplayDebuggerError,
	SPOOFABLE_IDENTITY_HEADERS,
	UpdateReplayJobSchema,
	assertReplayJobIntegrity,
	captureReplayJobTransaction,
	listOwnReplayJobs,
	parseReplayPlan,
	queueReplayPreviewTransaction,
	type PostgresBatch2FeatureRepository,
	type ReplayDebuggerPayload,
} from 'n8n-core';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';

import { Nrj8nReplayHost } from '@/services/nrj8n-replay-host';

type Principal = { tenantId: string; actorId: string };
type Context = ReturnType<Nrj8nReplayHost['context']>;
type Row = NonNullable<
	Awaited<ReturnType<PostgresBatch2FeatureRepository<ReplayDebuggerPayload>['findById']>>
>;
const Id = z.string().uuid();
const Capture = z
	.object({
		schemaVersion: z.literal(1),
		workflowId: z
			.string()
			.min(1)
			.max(255)
			.regex(/^[A-Za-z0-9_.:-]+$/),
		executionId: z.string().regex(/^[1-9][0-9]{0,9}$/),
		maxReplayAttempts: z.number().int().min(1).max(10).default(3),
		sandboxMemoryLimitMb: z.number().int().min(32).max(256).default(64),
		sandboxCpuTimeoutMs: z.number().int().min(50).max(5000).default(2000),
	})
	.strict();
const Change = z.object({ schemaVersion: z.literal(1), change: UpdateReplayJobSchema }).strict();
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
function reserve(p: Principal) {
	const keys = ['global', 'project:' + p.tenantId, 'actor:' + p.tenantId + ':' + p.actorId],
		max = [128, 16, 4];
	if (keys.some((key, index) => (streams.get(key) ?? 0) >= max[index]))
		throw new TooManyRequestsError('Too many replay progress streams.');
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

function metadata(row: Row) {
	assertReplayJobIntegrity(row);
	return {
		schemaVersion: 1,
		id: row.id,
		version: row.version,
		status: row.status,
		workflowId: row.payload.workflowId,
		executionId: row.payload.executionId,
		failureCode: row.payload.failureCode,
		replayAttempts: row.payload.replayAttempts,
		maxReplayAttempts: row.payload.maxReplayAttempts,
		degradedFallbackUsed: row.payload.degradedFallbackUsed,
		previewResult: row.payload.previewResult ?? null,
		liveReplayExecuted: false,
		createdAt: row.createdAt,
		updatedAt: row.updatedAt,
	};
}

@RootLevelController('/api/v2/nrj8n/replay-dead-letter-debugger')
export class Nrj8nReplayController {
	constructor(private readonly host: Nrj8nReplayHost) {}

	private fail(error: unknown): never {
		if (error instanceof ReplayDebuggerError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native replay unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid replay request.');
		if (
			error instanceof NotFoundError ||
			error instanceof ForbiddenError ||
			error instanceof BadRequestError ||
			error instanceof TooManyRequestsError ||
			error instanceof ConflictError
		)
			throw error;
		throw new ServiceUnavailableError('Native replay unavailable.');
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

	private async access(req: AuthenticatedRequest, res: Response, projectId: string) {
		for (const [header, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			)
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		}
		if (!this.host.ready)
			throw new ReplayDebuggerError(
				503,
				'REPLAY_NATIVE_UNAVAILABLE',
				'Native replay requires PostgreSQL.',
			);
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p)))
			throw new ForbiddenError('Project replay access denied.');
		const ctx = this.host.context(projectId);
		const rate = await ctx.rate.consume(projectId, 'f08:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('Replay rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, ctx };
	}

	private async authorized(ctx: Context, p: Principal, row: Row) {
		if (row.payload.createdBy !== p.actorId) return false;
		assertReplayJobIntegrity(row);
		return await ctx.authorize(p, row.payload, 'preview');
	}

	private async own(ctx: Context, p: Principal, id: string) {
		if (!Id.safeParse(id).success) throw new NotFoundError('Replay job not found.');
		const row = await ctx.repo.findById(p.tenantId, id);
		if (!row || !(await this.authorized(ctx, p, row)))
			throw new NotFoundError('Replay job not found.');
		return row;
	}

	@Post('/:projectId')
	@ProjectScope('project:update')
	async capture(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, ctx } = await this.access(req, res, projectId),
				input = Capture.parse(req.body),
				key = this.key(req);
			const loaded = await ctx.load(p, input.workflowId, input.executionId);
			const result = await captureReplayJobTransaction(
				ctx.coordinator,
				p,
				key,
				{
					workflowId: input.workflowId,
					executionId: input.executionId,
					failureCode: loaded.status,
					originalPayloadRef: 'native-execution:' + input.executionId,
					originalPayloadDigest: loaded.digest,
					maxReplayAttempts: input.maxReplayAttempts,
					sandboxMemoryLimitMb: input.sandboxMemoryLimitMb,
					sandboxCpuTimeoutMs: input.sandboxCpuTimeoutMs,
				},
				ctx.authorize,
			);
			res.status(result.deduplicated ? 200 : 201);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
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
			const { p, ctx } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			const rows = await listOwnReplayJobs(ctx.db, p, page.limit ?? 25, page.offset ?? 0),
				items = [];
			for (const row of rows) if (await this.authorized(ctx, p, row)) items.push(metadata(row));
			return { schemaVersion: 1, items };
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
			const { p, ctx } = await this.access(req, res, projectId);
			return metadata(await this.own(ctx, p, id));
		} catch (error) {
			return this.fail(error);
		}
	}

	@Patch('/:projectId/:id')
	@ProjectScope('project:update')
	async queue(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, ctx } = await this.access(req, res, projectId),
				input = Change.parse(req.body);
			await this.own(ctx, p, id);
			try {
				parseReplayPlan(input.change.operations);
			} catch {
				throw new BadRequestError('Invalid declarative preview plan.');
			}
			const result = await queueReplayPreviewTransaction(
				ctx.db,
				ctx.coordinator,
				p,
				id,
				this.key(req),
				input.change,
				ctx.encryptionKey,
				ctx.authorize,
			);
			res.status(result.deduplicated ? 200 : 202);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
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
			const { p, ctx } = await this.access(req, res, projectId);
			await this.own(ctx, p, id);
			const release = reserve(p),
				abort = new AbortController();
			const readCurrent = async () => await this.own(ctx, p, id);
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
								JSON.stringify(metadata(row)) +
								'\n\n';
						} else yield ': heartbeat\n\n';
						if (row.status !== 'preview_queued') return;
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
