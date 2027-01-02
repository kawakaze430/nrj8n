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
	AgentRunError,
	AgentRunNotFoundError,
	CreateAgentRunSchema,
	UpdateAgentRunSchema,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
	assertAgentRunIntegrity,
	cancelAgentRunTransaction,
	createAgentRunTransaction,
	listOwnAgentRuns,
	readAgentExtraction,
	type AgentOrchestrationPayload,
	type PostgresFeatureStateRepository,
} from 'n8n-core';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';

import { Nrj8nAgentHost } from '@/services/nrj8n-agent-host';

type Row = NonNullable<
	Awaited<ReturnType<PostgresFeatureStateRepository<AgentOrchestrationPayload>['findById']>>
>;
const Id = z.string().uuid();
const Create = z.object({ schemaVersion: z.literal(1), run: CreateAgentRunSchema }).strict();
const Cancel = z.object({ schemaVersion: z.literal(1), change: UpdateAgentRunSchema }).strict();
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
	const keys = ['global', 'project:' + tenant, 'actor:' + tenant + ':' + actor],
		limits = [128, 16, 4];
	if (keys.some((key, i) => (streams.get(key) ?? 0) >= limits[i]))
		throw new TooManyRequestsError('Too many agent progress streams.');
	for (const key of keys) streams.set(key, (streams.get(key) ?? 0) + 1);
	let done = false;
	return () => {
		if (done) return;
		done = true;
		for (const key of keys) {
			const n = (streams.get(key) ?? 1) - 1;
			if (n === 0) streams.delete(key);
			else streams.set(key, n);
		}
	};
}
function metadata(row: Row) {
	assertAgentRunIntegrity(row);
	return {
		schemaVersion: 1,
		id: row.id,
		status: row.status,
		version: row.version,
		agentName: row.payload.agentName,
		modelRoute: row.payload.modelRoute,
		effectiveModelRoute: row.payload.effectiveModelRoute ?? null,
		exactEvidenceCoverage: row.payload.confidenceScore,
		extractedKeys: row.payload.sourceSpans.map((span) => span.key),
		toolTrace: row.payload.toolTrace,
		degradedFallbackUsed: row.payload.degradedFallbackUsed,
		failureCode: row.payload.failureCode ?? null,
	};
}
@RootLevelController('/api/v2/nrj8n/langchain-mcp-agent-orchestration')
export class Nrj8nAgentController {
	constructor(private readonly host: Nrj8nAgentHost) {}
	private fail(error: unknown): never {
		if (error instanceof AgentRunError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native agent unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid agent request.');
		if (
			error instanceof NotFoundError ||
			error instanceof ForbiddenError ||
			error instanceof BadRequestError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native agent unavailable.');
	}
	private key(req: AuthenticatedRequest) {
		const value = req.headers['idempotency-key'];
		const count = req.rawHeaders.filter(
			(s, index) => index % 2 === 0 && s.toLowerCase() === 'idempotency-key',
		).length;
		if (
			typeof value !== 'string' ||
			value.trim().length === 0 ||
			Buffer.byteLength(value, 'utf8') > 255 ||
			value.includes('\0') ||
			count !== 1
		)
			throw new BadRequestError('Exactly one Idempotency-Key required.');
		return value;
	}
	private async access(req: AuthenticatedRequest, res: Response, projectId: string) {
		for (const [key, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === key.toLowerCase())
			)
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		}
		if (!this.host.ready)
			throw new AgentRunError(503, 'F04_PROVIDER_UNAVAILABLE', 'Native agent requires PostgreSQL.');
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p)))
			throw new ForbiddenError('Project agent access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f04:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('Agent rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, ctx };
	}
	private async own(
		ctx: ReturnType<Nrj8nAgentHost['context']>,
		p: { tenantId: string; actorId: string },
		id: string,
	) {
		if (!Id.safeParse(id).success) throw new AgentRunNotFoundError();
		const row = await ctx.repo.findById(p.tenantId, id);
		if (
			!row ||
			row.payload.createdBy !== p.actorId ||
			!(await ctx.authorize(p, row.payload.modelRoute, row.payload.allowedTools))
		)
			throw new AgentRunNotFoundError();
		assertAgentRunIntegrity(row);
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
			const { p, ctx } = await this.access(req, res, projectId);
			const input = Create.parse(req.body),
				key = this.key(req);
			const made = await createAgentRunTransaction(
				ctx.coordinator,
				p,
				key,
				input.run,
				ctx.encryptionKey,
				ctx.authorize,
			);
			res.status(made.deduplicated ? 200 : 202);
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
			const { p, ctx } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			const rows = await listOwnAgentRuns(ctx.db, p, page.limit, page.offset),
				items = [];
			for (const row of rows)
				if (await ctx.authorize(p, row.payload.modelRoute, row.payload.allowedTools))
					items.push(metadata(row));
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
			const { p, ctx } = await this.access(req, res, projectId),
				row = await this.own(ctx, p, id);
			return { ...metadata(row), extraction: readAgentExtraction(row, p, ctx.encryptionKey) };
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
			const { p, ctx } = await this.access(req, res, projectId),
				input = Cancel.parse(req.body);
			await this.own(ctx, p, id);
			const cancelled = await cancelAgentRunTransaction(
				ctx.db,
				ctx.coordinator,
				p,
				id,
				this.key(req),
				input.change,
				ctx.encryptionKey,
				ctx.authorize,
			);
			return { schemaVersion: 1, ...cancelled.result, deduplicated: cancelled.deduplicated };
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
			const release = reserve(projectId, p.actorId),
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
