import type { AuthenticatedRequest } from '@n8n/db';
import { Get, Param, Post, ProjectScope, RootLevelController } from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
	UnauthenticatedError,
} from '@n8n/errors';
import type { Request, Response } from 'express';
import {
	CreateBillingMeterSchema,
	StripeBillingError,
	Nrj8nIdempotencyConflict,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { z } from 'zod';

import { Nrj8nStripeBillingHost } from '@/services/nrj8n-stripe-billing-host';

const Create = z.object({ schemaVersion: z.literal(1), usage: CreateBillingMeterSchema }).strict();
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Ref = z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/);
const Invoice = z.string().regex(/^in_[A-Za-z0-9_]{1,124}$/);
const Portal = z
	.object({
		schemaVersion: z.literal(1),
		subscriptionId: z.string().regex(/^sub_[A-Za-z0-9_]{1,124}$/),
		accountKey: Ref,
		livemode: z.boolean(),
	})
	.strict();
@RootLevelController('/api/v2/nrj8n/stripe-usage-metering-self-serve-billing')
export class Nrj8nStripeBillingController {
	constructor(private readonly host: Nrj8nStripeBillingHost) {}
	private fail(error: unknown): never {
		if (error instanceof StripeBillingError) {
			if (error.statusCode === 401)
				throw new UnauthenticatedError('Stripe webhook authentication failed.');
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Native billing unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid billing request.');
		if (
			error instanceof UnauthenticatedError ||
			error instanceof ForbiddenError ||
			error instanceof BadRequestError ||
			error instanceof NotFoundError ||
			error instanceof ConflictError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Native billing unavailable.');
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
			throw new StripeBillingError(
				'Native billing requires PostgreSQL.',
				503,
				'BILLING_UNAVAILABLE',
			);
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!(await this.host.authorizeUser(p)))
			throw new ForbiddenError('Project billing access denied.');
		const ctx = this.host.context(projectId),
			rate = await ctx.rate.consume(projectId, 'f20:' + p.actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('billing rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { p, ...ctx };
	}
	@Post('/webhooks/:endpointId', { skipAuth: true, ipRateLimit: true })
	async webhook(
		req: Request,
		res: Response,
		@Param('endpointId') endpointId: string,
	): Promise<unknown> {
		try {
			const signature = req.headers['stripe-signature'],
				count = req.rawHeaders.filter(
					(item, i) => i % 2 === 0 && item.toLowerCase() === 'stripe-signature',
				).length;
			if (
				typeof signature !== 'string' ||
				count !== 1 ||
				!Buffer.isBuffer(req.rawBody) ||
				req.rawBody.length > 1048576 ||
				(req.headers['content-encoding'] && req.headers['content-encoding'] !== 'identity')
			)
				throw new UnauthenticatedError('Stripe webhook authentication failed.');
			res.setHeader('Cache-Control', 'no-store');
			const { service } = this.host.context();
			return {
				received: true,
				result: await service.processWebhook(Ref.parse(endpointId), req.rawBody, signature),
			};
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/meters')
	@ProjectScope('project:manageMembers')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Create.parse(req.body),
				result = await service.create(p, this.key(req), input.usage);
			res.status(result.deduplicated || result.result.eventDeduplicated ? 200 : 201);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/meters/:id')
	@ProjectScope('project:read')
	async meter(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, meter } = await this.access(req, res, projectId),
				record = await meter(p, Digest.parse(id));
			if (!record) throw new NotFoundError('Meter unavailable.');
			return { schemaVersion: 1, ...record };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/invoices/:accountKey/:mode/:id')
	@ProjectScope('project:read')
	async invoice(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('accountKey') accountKey: string,
		@Param('mode') mode: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				record = await service.getInvoice(
					p,
					Ref.parse(accountKey),
					z.enum(['test', 'live']).parse(mode) === 'live',
					Invoice.parse(id),
				);
			if (!record) throw new NotFoundError('Invoice unavailable.');
			return { schemaVersion: 1, ...record };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/worker/dispatch')
	@ProjectScope('project:manageMembers')
	async dispatch(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			z.object({ schemaVersion: z.literal(1) })
				.strict()
				.parse(req.body);
			return { schemaVersion: 1, delivery: await service.dispatch(p) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Get('/:projectId/plans')
	@ProjectScope('project:read')
	async plans(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, plans } = await this.access(req, res, projectId);
			return { schemaVersion: 1, items: await plans(p) };
		} catch (error) {
			return this.fail(error);
		}
	}
	@Post('/:projectId/portal')
	@ProjectScope('project:manageMembers')
	async portal(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, portal } = await this.access(req, res, projectId),
				input = Portal.parse(req.body);
			return {
				schemaVersion: 1,
				...(await portal(p, input.subscriptionId, input.accountKey, input.livemode, this.key(req))),
			};
		} catch (error) {
			return this.fail(error);
		}
	}

	@Get('/:projectId/subscriptions/:accountKey/:mode/:subscriptionId/evidence')
	@ProjectScope('project:read')
	async evidence(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('accountKey') accountKey: string,
		@Param('mode') mode: string,
		@Param('subscriptionId') subscriptionId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId);
			return {
				schemaVersion: 1,
				...(await service.subscriptionEvidence(
					p,
					z
						.string()
						.regex(/^sub_[A-Za-z0-9_]{1,124}$/)
						.parse(subscriptionId),
					Ref.parse(accountKey),
					z.enum(['test', 'live']).parse(mode) === 'live',
				)),
			};
		} catch (error) {
			return this.fail(error);
		}
	}

	@Post('/:projectId/worker/ingest')
	@ProjectScope('project:manageMembers')
	async ingest(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, enqueueMeasured } = await this.access(req, res, projectId);
			z.object({ schemaVersion: z.literal(1) })
				.strict()
				.parse(req.body);
			return { schemaVersion: 1, ...(await enqueueMeasured(p)) };
		} catch (error) {
			return this.fail(error);
		}
	}
}
