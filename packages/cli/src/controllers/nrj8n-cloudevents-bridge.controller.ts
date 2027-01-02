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
	CloudEventsBridgeError,
	CreateBridgeRuleSchema,
	UpdateBridgeRuleSchema,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
	type CloudEventsBridgePayload,
} from 'n8n-core';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';

import { Nrj8nCloudEventsBridgeHost } from '@/services/nrj8n-cloudevents-bridge-host';

const Id = z.string().uuid();
const Create = z.object({ schemaVersion: z.literal(1), rule: CreateBridgeRuleSchema }).strict();
const Update = z.object({ schemaVersion: z.literal(1), change: UpdateBridgeRuleSchema }).strict();
const Ingress = z
	.object({ schemaVersion: z.literal(1), eventRef: z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/) })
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
type Rule = { id: string; status: string; version: number; payload: CloudEventsBridgePayload };
function metadata(row: Rule) {
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		sourceEventType: row.payload.sourceEventType,
		targetWorkflowId: row.payload.targetWorkflowId,
		filterExpression: row.payload.filterExpression ?? null,
		maxRetries: row.payload.maxRetries,
		deadLetterEnabled: row.payload.deadLetterEnabled,
		dispatchedCount: row.payload.dispatchedCount,
		degradedFallbackUsed: row.payload.degradedFallbackUsed,
	};
}
const streams = new Map<string, number>();
function reserve(tenant: string, actor: string) {
	const keys = ['global', 'project:' + tenant, 'actor:' + tenant + ':' + actor],
		caps = [128, 16, 4];
	if (keys.some((key, i) => (streams.get(key) ?? 0) >= caps[i]))
		throw new TooManyRequestsError('Too many bridge streams.');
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
@RootLevelController('/api/v2/nrj8n/r03-cloudevents-durable-workflow-bridge')
export class Nrj8nCloudEventsBridgeController {
	constructor(private readonly host: Nrj8nCloudEventsBridgeHost) {}
	private fail(error: unknown): never {
		if (error instanceof CloudEventsBridgeError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native bridge unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid bridge request.');
		if (
			error instanceof ForbiddenError ||
			error instanceof BadRequestError ||
			error instanceof NotFoundError ||
			error instanceof ConflictError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native bridge unavailable.');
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
			throw new CloudEventsBridgeError(
				503,
				'BRIDGE_NATIVE_UNAVAILABLE',
				'Native bridge requires PostgreSQL.',
			);
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p)))
			throw new ForbiddenError('Project bridge access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f13:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('Bridge rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, ctx };
	}
	@Post('/:projectId')
	@ProjectScope('project:manageMembers')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, ctx } = await this.access(req, res, projectId),
				input = Create.parse(req.body);
			const result = await ctx.createRule(p, this.key(req), input.rule);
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
			const { p, ctx } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			const rows = await ctx.repo.listByTenant(projectId, page.limit ?? 25, page.offset ?? 0),
				items = [];
			for (const row of rows)
				if (await ctx.authorize(p, row.payload.targetWorkflowId, 'read'))
					items.push(metadata(await ctx.getRule(p, row.id, 'read')));
			return { schemaVersion: 1, items };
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
			const { p, ctx } = await this.access(req, res, projectId);
			return { schemaVersion: 1, ...metadata(await ctx.getRule(p, Id.parse(id), 'read')) };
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
			const { p, ctx } = await this.access(req, res, projectId),
				input = Update.parse(req.body),
				result = await ctx.updateRule(p, Id.parse(id), this.key(req), input.change);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/:id/events')
	@ProjectScope('project:update')
	async ingress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, ctx } = await this.access(req, res, projectId),
				input = Ingress.parse(req.body),
				result = await ctx.ingest(p, Id.parse(id), input.eventRef);
			res.status(result.deduplicated ? 200 : result.result.matched ? 202 : 200);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:id/receipts')
	@ProjectScope('project:read')
	async receipts(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, ctx } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			await ctx.getRule(p, Id.parse(id), 'read');
			return {
				schemaVersion: 1,
				items: await ctx.receipts(id, page.limit ?? 25, page.offset ?? 0),
			};
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:id/progress')
	@ProjectScope('project:read')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, ctx } = await this.access(req, res, projectId);
			await ctx.getRule(p, Id.parse(id), 'read');
			const release = reserve(projectId, p.actorId),
				abort = new AbortController(),
				close = () => {
					abort.abort();
					release();
				};
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('X-Accel-Buffering', 'no');
			res.once('close', close);
			async function* frames() {
				const deadline = Date.now() + 5000;
				let version = 0,
					last = '';
				try {
					while (!abort.signal.aborted && Date.now() < deadline) {
						const row = metadata(await ctx.getRule(p, id, 'read')),
							receipts = await ctx.receipts(id, 1, 0),
							key = receipts[0]?.operationId ?? '';
						if (row.version !== version || key !== last) {
							version = row.version;
							last = key;
							yield 'event: progress\ndata: ' +
								JSON.stringify({ schemaVersion: 1, rule: row, lastReceipt: receipts[0] ?? null }) +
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
