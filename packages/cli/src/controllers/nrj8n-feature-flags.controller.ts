import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	type AuthenticatedRequest,
	type EntityManager,
} from '@n8n/db';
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
	FeatureFlagService,
	FeatureFlagError,
	CreateFeatureFlagSchema,
	UpdateFeatureFlagSchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { z } from 'zod';
import { userHasScopes } from '@/permissions.ee/check-access';
import { configuredFlagPolicy } from '@/services/nrj8n-flag-sdk-signing';

const Create = z.object({ schemaVersion: z.literal(1), flag: CreateFeatureFlagSchema }).strict();
const Change = z.object({ schemaVersion: z.literal(1), change: UpdateFeatureFlagSchema }).strict();
const Key = z.string().regex(/^[a-z0-9_.-]{2,128}$/);
const Evaluate = z.object({ schemaVersion: z.literal(1), key: Key }).strict();
const Id = z.string().uuid();
const Page = z
	.object({
		limit: z
			.string()
			.regex(/^[1-9][0-9]{0,2}$/)
			.transform(Number)
			.pipe(z.number().max(200))
			.optional(),
		offset: z
			.string()
			.regex(/^(0|[1-9][0-9]{0,6})$/)
			.transform(Number)
			.optional(),
	})
	.strict();

@RootLevelController('/api/v2/nrj8n/r16-feature-flags-controlled-rollout-sdk')
export class Nrj8nFeatureFlagsController {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
	) {}
	private fail(error: unknown): never {
		if (error instanceof FeatureFlagError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Feature flags unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict)
			throw new ConflictError(error.message, undefined, { code: error.code });
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid flag request.');
		if (
			error instanceof ForbiddenError ||
			error instanceof NotFoundError ||
			error instanceof BadRequestError ||
			error instanceof TooManyRequestsError
		)
			throw error;
		throw new ServiceUnavailableError('Feature flags unavailable.');
	}
	private key(req: AuthenticatedRequest) {
		const value = req.headers['idempotency-key'],
			count = req.rawHeaders.filter(
				(v, i) => i % 2 === 0 && v.toLowerCase() === 'idempotency-key',
			).length;
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			value.includes('\0') ||
			Buffer.byteLength(value) > 255 ||
			count !== 1
		)
			throw new BadRequestError('Exactly one Idempotency-Key required.');
		return value;
	}
	private async access(req: AuthenticatedRequest, res: Response, tenantId: string, write = false) {
		for (const [header, value] of Object.entries(req.headers))
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			)
				throw new ForbiddenError('Spoofed identity headers forbidden.');
		if (!this.source.isInitialized || this.source.options.type !== 'postgres')
			throw new FeatureFlagError(503, 'FLAG_UNAVAILABLE', 'PostgreSQL required.');
		const actorId = req.user.id,
			generation = (req.user as Person).sessionGeneration;
		if (!Number.isSafeInteger(generation) || generation < 0)
			throw new ForbiddenError('Person session required.');
		const p = { tenantId, actorId },
			source = this.source;
		let tx: ReturnType<DataSource['createQueryRunner']> | undefined;
		const manager = (): EntityManager => (tx?.isTransactionActive ? tx.manager : source.manager);
		const member = async (manage: boolean) => {
			const db = manager(),
				actor = await db.findOne(Person, {
					where: { id: actorId, disabled: false },
					relations: { role: true, authIdentities: true },
				});
			if (!actor || actor.isPending || actor.sessionGeneration !== generation) return null;
			const relation = await db.findOne(ProjectRelation, {
				where: { projectId: tenantId, userId: actorId },
				relations: { role: true },
			});
			if (
				!relation ||
				!(await userHasScopes(
					actor,
					[manage ? 'project:update' : 'project:read'],
					false,
					{ projectId: tenantId },
					db,
				))
			)
				return null;
			return { actor, relation };
		};
		if (!(await member(write))) throw new ForbiddenError('Project flag access denied.');
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, true);
					} finally {
						await runner.release();
					}
				},
			},
			this.config.tablePrefix,
		);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.config.tablePrefix,
			createRunner: () => {
				tx = source.createQueryRunner();
				return tx;
			},
		});
		const rate = await new PostgresTenantRateLimiter(db, {
			capacity: 120,
			refillPerSecond: 10,
		}).consume(tenantId, 'f25:' + actorId);
		if (!rate.allowed) {
			res.setHeader('Retry-After', String(rate.retryAfterSeconds));
			throw new TooManyRequestsError('Flag rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		const service = new FeatureFlagService(
			db,
			coordinator,
			async (principal, _key, action) =>
				principal.tenantId === tenantId &&
				principal.actorId === actorId &&
				!!(await member(action !== 'read' && action !== 'evaluate')),
			async (principal) => {
				if (principal.tenantId !== tenantId || principal.actorId !== actorId) return [];
				const m = await member(false);
				if (!m) throw new ForbiddenError('Flag audience unavailable.');
				// Never take audiences or the subject id from request JSON, query or headers.
				return [
					'tenant:' + tenantId,
					'global-role:' + m.actor.role.slug,
					'project-role:' + m.relation.role.slug,
				];
			},
		);
		return { p, service };
	}
	@Post('/:projectId')
	@ProjectScope('project:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId, true),
				input = Create.parse(req.body),
				result = await service.create(p, this.key(req), input.flag);
			res.status(result.deduplicated ? 200 : 201);
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (e) {
			return this.fail(e);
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
			const { p, service } = await this.access(req, res, projectId),
				page = Page.parse(req.query);
			return { schemaVersion: 1, items: await service.list(p, page.limit, page.offset) };
		} catch (e) {
			return this.fail(e);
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
			const { p, service } = await this.access(req, res, projectId),
				result = await service.getById(p, Id.parse(id));
			if (!result) throw new NotFoundError('Flag not found.');
			return { schemaVersion: 1, ...result };
		} catch (e) {
			return this.fail(e);
		}
	}
	@Patch('/:projectId/:id')
	@ProjectScope('project:update')
	async change(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId, true),
				input = Change.parse(req.body),
				result = await service.update(p, Id.parse(id), this.key(req), input.change);
			if (!result) throw new NotFoundError('Flag not found.');
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		} catch (e) {
			return this.fail(e);
		}
	}
	@Post('/:projectId/evaluate')
	@ProjectScope('project:read')
	async evaluate(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				input = Evaluate.parse(req.body);
			return { schemaVersion: 1, ...(await service.evaluateForSubject(p, input.key)) };
		} catch (e) {
			return this.fail(e);
		}
	}
	@Get('/:projectId/sdk/:flagKey')
	@ProjectScope('project:read')
	async sdk(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('flagKey') flagKey: string,
	): Promise<unknown> {
		try {
			const { p, service } = await this.access(req, res, projectId),
				policy = await service.sdkPolicyForSubject(p, Key.parse(flagKey));
			if (!policy) return { schemaVersion: 1, available: false };
			return {
				schemaVersion: 1,
				available: true,
				actorId: p.actorId,
				...configuredFlagPolicy(policy),
			};
		} catch (e) {
			return this.fail(e);
		}
	}
}
