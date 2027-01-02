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
	CreateMcpToolContractSchema,
	UpdateMcpToolContractSchema,
	InvokeMcpToolSchema,
	McpContractError,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';

import { Nrj8nMcpContractHost } from '@/services/nrj8n-mcp-contract-host';

const Register = z
	.object({ schemaVersion: z.literal(1), contract: CreateMcpToolContractSchema })
	.strict();
const Revoke = z
	.object({ schemaVersion: z.literal(1), change: UpdateMcpToolContractSchema })
	.strict();
const Invoke = z.object({ schemaVersion: z.literal(1), invocation: InvokeMcpToolSchema }).strict();
const Id = z.string().regex(/^[a-f0-9]{64}$/);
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
		caps = [128, 16, 4];
	if (keys.some((key, i) => (streams.get(key) ?? 0) >= caps[i]))
		throw new TooManyRequestsError('Too many MCP streams.');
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
@RootLevelController('/api/v2/nrj8n/typed-mcp-server-tool-schema-contract')
export class Nrj8nMcpContractController {
	constructor(private readonly host: Nrj8nMcpContractHost) {}
	private fail(error: unknown): never {
		if (error instanceof McpContractError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native MCP unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError || error instanceof TypeError)
			throw new BadRequestError('Invalid typed MCP request or evidence.');
		if (
			error instanceof BadRequestError ||
			error instanceof ForbiddenError ||
			error instanceof NotFoundError ||
			error instanceof ConflictError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native MCP unavailable.');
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
			throw new McpContractError(
				503,
				'MCP_AUTHORITY_UNAVAILABLE',
				'Native MCP requires PostgreSQL.',
			);
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p))) throw new ForbiddenError('Project MCP access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f12:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('MCP rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, service: ctx.service };
	}
	private async invocation(
		service: ReturnType<Nrj8nMcpContractHost['context']>['service'],
		p: { tenantId: string; actorId: string },
		id: string,
	) {
		if (!Id.safeParse(id).success) throw new NotFoundError('MCP invocation not found.');
		const result = await service.getInvocation(p, id);
		if (!result) throw new NotFoundError('MCP invocation not found.');
		return result;
	}
	@Post('/:projectId/contracts')
	@ProjectScope('project:manageMembers')
	async register(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Register.parse(req.body);
			const result = await service.create(p, this.key(req), input.contract);
			res.status(result.status === 'local_pending' ? 202 : 200);
			return { schemaVersion: 1, contract: result };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/contracts')
	@ProjectScope('project:read')
	async list(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			return { schemaVersion: 1, items: await service.list(p, page.limit, page.offset) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/contracts/:id')
	@ProjectScope('project:read')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				result = await service.getById(p, Id.parse(id));
			if (!result) throw new NotFoundError('MCP contract not found.');
			return { schemaVersion: 1, contract: result };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Patch('/:projectId/contracts/:id')
	@ProjectScope('project:manageMembers')
	async revoke(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Revoke.parse(req.body);
			const result = await service.update(p, Id.parse(id), this.key(req), input.change);
			return { schemaVersion: 1, contract: result };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/invocations')
	@ProjectScope('project:update')
	async invoke(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Invoke.parse(req.body);
			const result = await service.invoke(p, this.key(req), input.invocation);
			res.status(result.deduplicated ? 200 : 202);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/invocations/:id')
	@ProjectScope('project:read')
	async readInvocation(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			return { schemaVersion: 1, ...(await this.invocation(service, p, id)) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/invocations/:id/output')
	@ProjectScope('project:read')
	async output(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			await this.invocation(service, p, id);
			return { schemaVersion: 1, output: await service.readInvocationOutput(p, id) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/invocations/:id/progress')
	@ProjectScope('project:read')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			await this.invocation(service, p, id);
			const release = reserve(projectId, p.actorId),
				abort = new AbortController();
			const readCurrent = async () => await this.invocation(service, p, id);
			const close = () => {
				abort.abort();
				release();
			};
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('X-Accel-Buffering', 'no');
			res.once('close', close);
			async function* frames() {
				const deadline = Date.now() + 15000;
				let last = '';
				try {
					while (!abort.signal.aborted && Date.now() < deadline) {
						const row = await readCurrent(),
							key = row.status + ':' + row.contractStatus;
						if (last !== key) {
							last = key;
							yield 'event: progress\ndata: ' +
								JSON.stringify({ schemaVersion: 1, ...row }) +
								'\n\n';
						} else yield ': heartbeat\n\n';
						if (row.status === 'completed' || row.contractStatus === 'revoked') return;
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
