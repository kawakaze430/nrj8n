import type { AuthenticatedRequest, Person } from '@n8n/db';
import { Get, Param, Patch, Post, ProjectScope, RootLevelController } from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	LockedError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Response } from 'express';
import { Readable } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import {
	CrdtOperationSchema,
	CrdtPresenceError,
	Nrj8nIdempotencyConflict,
	PresenceCursorSchema,
	SPOOFABLE_IDENTITY_HEADERS,
	UpdateCrdtSnapshotSchema,
	operationDigest,
} from 'n8n-core';
import { z } from 'zod';

import { Nrj8nCrdtHost } from '@/services/nrj8n-crdt-host';

const Id = z
	.string()
	.regex(/^[A-Za-z0-9_.:-]{1,128}$/)
	.refine((v) => !['.', '..', '__proto__', 'constructor', 'prototype'].includes(v));
const Snapshot = z.string().uuid();
const Create = z.object({ schemaVersion: z.literal(1) }).strict();
const Operation = z
	.object({ schemaVersion: z.literal(1), operation: CrdtOperationSchema })
	.strict();
const Cursor = z.object({ schemaVersion: z.literal(1), cursor: PresenceCursorSchema }).strict();
const Status = z.object({ schemaVersion: z.literal(1), change: UpdateCrdtSnapshotSchema }).strict();
const Save = z
	.object({
		schemaVersion: z.literal(1),
		version: z.number().int().min(1).max(2147483646),
		expectedChecksum: z.string().min(1).max(256),
	})
	.strict();
const Page = z
	.object({
		after: z
			.string()
			.regex(/^(0|[1-9][0-9]{0,9})$/)
			.transform(Number)
			.pipe(z.number().max(2147483647))
			.optional(),
		limit: z
			.string()
			.regex(/^[1-9][0-9]{0,2}$/)
			.transform(Number)
			.pipe(z.number().max(100))
			.optional(),
	})
	.strict();
const protocol = 'nrj8n-causal-register-v1';
const absent = () => new NotFoundError('Collaboration document not found.');

@RootLevelController('/api/v2/nrj8n/r11-crdt-multiplayer-co-editing-presence')
export class Nrj8nCrdtController {
	private readonly streams = new Map<string, number>();
	constructor(private readonly host: Nrj8nCrdtHost) {}

	private fail(error: unknown): never {
		if (error instanceof CrdtPresenceError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw absent();
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native collaboration unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid collaboration request.');
		if (
			error instanceof BadRequestError ||
			error instanceof ForbiddenError ||
			error instanceof NotFoundError ||
			error instanceof ConflictError ||
			error instanceof LockedError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native collaboration unavailable.');
	}
	private header(req: AuthenticatedRequest, name: string, optional = false) {
		const value = req.headers[name],
			count = req.rawHeaders.filter((v, i) => i % 2 === 0 && v.toLowerCase() === name).length;
		if (optional && value === undefined && count === 0) return undefined;
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			value.includes('\0') ||
			count !== 1 ||
			Buffer.byteLength(value) > (name === 'idempotency-key' ? 255 : 2048)
		)
			throw new BadRequestError('Invalid ' + name + ' header.');
		return value;
	}
	private key(req: AuthenticatedRequest) {
		const value = this.header(req, 'idempotency-key');
		if (!value) throw new BadRequestError('Idempotency-Key required.');
		return value;
	}
	private device(req: AuthenticatedRequest) {
		const value = this.header(req, 'x-nrj8n-device');
		if (!value) throw new BadRequestError('Device token required.');
		return value;
	}
	private async access(
		req: AuthenticatedRequest,
		res: Response,
		tenantId: string,
		workflowId: string,
	) {
		for (const [header, value] of Object.entries(req.headers))
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			)
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		Id.parse(tenantId);
		Id.parse(workflowId);
		const sessionGeneration = (req.user as Person).sessionGeneration;
		if (!Number.isSafeInteger(sessionGeneration) || sessionGeneration < 0)
			throw new ForbiddenError('Person session required.');
		const ctx = this.host.context({
			tenantId,
			workflowId,
			actorId: req.user.id,
			sessionGeneration,
		});
		if (!(await ctx.authorize())) throw new ForbiddenError('Workflow collaboration access denied.');
		const rate = await ctx.rate.consume(tenantId, 'f22:' + req.user.id);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('Collaboration rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return ctx;
	}
	@Get('/:projectId/:workflowId')
	@ProjectScope('workflow:read')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		try {
			const ctx = await this.access(req, res, projectId, workflowId);
			const snapshot = await ctx.service.getByDocument(ctx.principal, workflowId),
				baseline = await ctx.baseline();
			return {
				schemaVersion: 1,
				protocol,
				baseline,
				snapshot,
				presence: snapshot ? await ctx.service.presence(ctx.principal, snapshot.id) : [],
			};
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/:workflowId')
	@ProjectScope('workflow:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
	): Promise<unknown> {
		try {
			const ctx = await this.access(req, res, projectId, workflowId);
			Create.parse(req.body);
			const result = await ctx.service.create(ctx.principal, this.key(req), {
				documentId: workflowId,
			});
			res.status(result.deduplicated ? 200 : 201);
			return { schemaVersion: 1, protocol, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/:workflowId/:snapshotId/join')
	@ProjectScope('workflow:read')
	async join(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('snapshotId') snapshotId: string,
	): Promise<unknown> {
		try {
			const ctx = await this.access(req, res, projectId, workflowId);
			Create.parse(req.body);
			return {
				schemaVersion: 1,
				protocol,
				...(await ctx.join(
					Snapshot.parse(snapshotId),
					this.key(req),
					this.header(req, 'x-nrj8n-device', true),
				)),
			};
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/:workflowId/:snapshotId/operations')
	@ProjectScope('workflow:update')
	async apply(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('snapshotId') snapshotId: string,
	): Promise<unknown> {
		try {
			const ctx = await this.access(req, res, projectId, workflowId),
				id = Snapshot.parse(snapshotId),
				p = ctx.requireDevice(id, this.device(req)),
				input = Operation.parse(req.body);
			await ctx.requireSnapshot(p, id);
			try {
				operationDigest({ ...input.operation, clientId: p.clientId } as Parameters<
					typeof operationDigest
				>[0]);
			} catch {
				throw new BadRequestError('Invalid causal operation.');
			}
			const result = await ctx.service.apply(p, id, this.key(req), input.operation);
			if (!result) throw absent();
			return { schemaVersion: 1, protocol, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:workflowId/:snapshotId/operations')
	@ProjectScope('workflow:read')
	async operations(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('snapshotId') snapshotId: string,
	): Promise<unknown> {
		try {
			const ctx = await this.access(req, res, projectId, workflowId),
				id = Snapshot.parse(snapshotId),
				page = Page.parse(req.query);
			await ctx.requireSnapshot(ctx.principal, id);
			const result = await ctx.service.readOperations(ctx.principal, id, page.after, page.limit);
			if (!result) throw absent();
			return { schemaVersion: 1, protocol, ...result };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/:workflowId/:snapshotId/heartbeat')
	@ProjectScope('workflow:read')
	async heartbeat(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('snapshotId') snapshotId: string,
	): Promise<unknown> {
		try {
			const ctx = await this.access(req, res, projectId, workflowId),
				id = Snapshot.parse(snapshotId),
				p = ctx.requireDevice(id, this.device(req)),
				input = Cursor.parse(req.body);
			await ctx.requireSnapshot(p, id);
			if (!(await ctx.service.heartbeat(p, id, input.cursor)))
				throw new ForbiddenError('Join the collaboration document first.');
			return { schemaVersion: 1, protocol, active: true };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Patch('/:projectId/:workflowId/:snapshotId')
	@ProjectScope('workflow:update')
	async change(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('snapshotId') snapshotId: string,
	): Promise<unknown> {
		try {
			const ctx = await this.access(req, res, projectId, workflowId),
				id = Snapshot.parse(snapshotId),
				input = Status.parse(req.body);
			await ctx.requireSnapshot(ctx.principal, id);
			const result = await ctx.service.update(ctx.principal, id, this.key(req), input.change);
			if (!result) throw absent();
			return { schemaVersion: 1, protocol, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/:workflowId/:snapshotId/save-draft')
	@ProjectScope('workflow:update')
	async save(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('snapshotId') snapshotId: string,
	): Promise<unknown> {
		try {
			const ctx = await this.access(req, res, projectId, workflowId),
				id = Snapshot.parse(snapshotId),
				p = ctx.requireDevice(id, this.device(req)),
				input = Save.parse(req.body);
			await ctx.requireSnapshot(p, id);
			const result = await ctx.save(p, id, this.key(req), input.version, input.expectedChecksum);
			return { schemaVersion: 1, protocol, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/:workflowId/:snapshotId/stream')
	@ProjectScope('workflow:read')
	async stream(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('workflowId') workflowId: string,
		@Param('snapshotId') snapshotId: string,
	): Promise<Readable> {
		try {
			const ctx = await this.access(req, res, projectId, workflowId),
				id = Snapshot.parse(snapshotId),
				first = await ctx.requireSnapshot(ctx.principal, id);
			const key = projectId + ':' + req.user.id,
				count = this.streams.get(key) ?? 0;
			if (count >= 2 || Array.from(this.streams.values()).reduce((a, b) => a + b, 0) >= 64)
				throw new TooManyRequestsError('Collaboration stream capacity exceeded.');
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
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('Cache-Control', 'no-store');
			res.setHeader('X-Accel-Buffering', 'no');
			res.setHeader('X-Content-Type-Options', 'nosniff');
			// Bounded polling of the durable journal is cross-main safe. This is the SSE
			// fallback protocol, not Yjs wire compatibility or a sub-40ms latency claim.
			async function* frames() {
				try {
					const deadline = Date.now() + 30000;
					let previous = '',
						snapshot = first;
					while (!abort.signal.aborted && Date.now() < deadline) {
						if (!(await ctx.authorize())) return;
						const presence = await ctx.service.presence(ctx.principal, id);
						const frame = JSON.stringify({
							version: snapshot.version,
							stateDigest: snapshot.stateDigest,
							status: snapshot.status,
							presence,
						});
						if (frame !== previous) {
							previous = frame;
							yield 'event: revision\ndata: ' + frame + '\n\n';
						}
						if (snapshot.status === 'archived') return;
						await delay(500, undefined, { signal: abort.signal });
						snapshot = await ctx.requireSnapshot(ctx.principal, id);
					}
				} catch {
					/* Revocation, disconnect or database error closes the stream. */
				} finally {
					res.off('close', close);
					release();
				}
			}
			return Readable.from(frames(), { objectMode: false, highWaterMark: 16384 });
		} catch (error) {
			return this.fail(error);
		}
	}
}
