import { DatabaseConfig } from '@n8n/config';
import { DataSource, ProjectRepository, type AuthenticatedRequest } from '@n8n/db';
import { Get, Post, Param, ProjectScope, RootLevelController } from '@n8n/decorators';
import {
	BadRequestError,
	ConflictError,
	ForbiddenError,
	NotFoundError,
	ServiceUnavailableError,
	TooManyRequestsError,
} from '@n8n/errors';
import type { Response } from 'express';
import { z } from 'zod';
import {
	ConfiguredRegionalAuthority,
	GeoReplicationService,
	GeoReplicationError,
	RegionalProtocolError,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	createNrj8nQueryExecutor,
	PostgresTenantRateLimiter,
	SignedRegionalVersionSchema,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Key = z.string().min(1).max(255);
const BodySchema = z.discriminatedUnion('action', [
	z.object({ action: z.literal('create'), idempotencyKey: Key, profileRef: Ref }).strict(),
	z
		.object({
			action: z.literal('advance-epoch'),
			idempotencyKey: Key,
			profileRef: Ref,
			version: z.number().int().positive(),
		})
		.strict(),
	z.object({ action: z.literal('observe'), idempotencyKey: Key, evidence: z.unknown() }).strict(),
	z.object({ action: z.literal('route-read'), edgeRef: Ref }).strict(),
	z.object({ action: z.literal('route-write'), edgeRef: Ref, fence: z.unknown() }).strict(),
	z
		.object({
			action: z.literal('local-metadata'),
			idempotencyKey: Key,
			edgeRef: Ref,
			keyRef: Ref,
			signed: SignedRegionalVersionSchema,
			fence: z.unknown().optional(),
		})
		.strict(),
	z
		.object({
			action: z.literal('replicate-metadata'),
			idempotencyKey: Key,
			keyRef: Ref,
			signed: SignedRegionalVersionSchema,
		})
		.strict(),
	z.object({ action: z.literal('read-metadata'), keyRef: Ref }).strict(),
]);
@RootLevelController('/api/v2/nrj8n/active-active-multi-region-geo-replication')
export class Nrj8nRegionalController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
	) {}
	private async service(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		work: (svc: GeoReplicationService) => Promise<unknown>,
	) {
		for (const [key, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((header) => header === key.toLowerCase())
			)
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		}
		if (!(await this.projectRepository.existsBy({ id: projectId })))
			throw new NotFoundError('Project not found.');
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('Regional directory requires PostgreSQL.');
		// Configuration is deployment-owned, not supplied by the API requester.
		let authority: ConfiguredRegionalAuthority;
		try {
			authority = new ConfiguredRegionalAuthority(process.env.NRJ8N_REGIONAL_PROFILES ?? '');
		} catch {
			throw new ServiceUnavailableError('Trusted regional profiles are not configured.');
		}
		// Release each read connection before a separate mutation transaction.
		const source = this.dataSource;
		const executor = createNrj8nQueryExecutor(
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
			this.databaseConfig.tablePrefix,
		);
		try {
			const limiter = new PostgresTenantRateLimiter(executor, {
				capacity: 120,
				refillPerSecond: 2,
			});
			const admission = await limiter.consume(projectId, 'regional:api');
			if (!admission.allowed) {
				res.setHeader('Retry-After', String(admission.retryAfterSeconds));
				throw new TooManyRequestsError('Regional API rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			const svc = new GeoReplicationService(
				executor,
				new Nrj8nMutationCoordinator({
					databaseType: this.dataSource.options.type,
					createRunner: () => this.dataSource.createQueryRunner(),
					tablePrefix: this.databaseConfig.tablePrefix,
				}),
				authority,
			);
			return await work(svc);
		} catch (error) {
			if (error instanceof GeoReplicationError) {
				if (error.statusCode === 404)
					throw new NotFoundError('Regional directory or resource unavailable.');
				throw new ConflictError(error.message);
			}
			if (error instanceof RegionalProtocolError) throw new ConflictError(error.message);
			if (error instanceof Nrj8nIdempotencyConflict) throw new ConflictError(error.message);
			if (error instanceof z.ZodError)
				throw new BadRequestError('Invalid regional request schema.');
			throw error;
		}
	}
	@Get('/:projectId/:directoryId')
	@ProjectScope('project:read')
	async get(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('directoryId') directoryId: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			async (svc) =>
				await svc.getById(
					{ tenantId: projectId, actorId: req.user.id },
					{ workspaceId: projectId, directoryId },
				),
		);
	}
	@Post('/:projectId/:directoryId')
	@ProjectScope('project:update')
	async post(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('directoryId') directoryId: string,
	): Promise<unknown> {
		const parsed = BodySchema.safeParse(req.body);
		if (!parsed.success) throw new BadRequestError('Invalid regional request schema.');
		const i = parsed.data,
			p = { tenantId: projectId, actorId: req.user.id },
			s = { workspaceId: projectId, directoryId };
		return await this.service(req, res, projectId, async (svc) => {
			switch (i.action) {
				case 'create':
					return await svc.create(p, i.idempotencyKey, { ...s, profileRef: i.profileRef });
				case 'advance-epoch':
					return await svc.update(p, i.idempotencyKey, {
						...s,
						profileRef: i.profileRef,
						version: i.version,
					});
				case 'observe':
					return await svc.recordHealth(p, i.idempotencyKey, s, i.evidence);
				case 'route-read':
					return await svc.routeRead(p, { ...s, edgeRef: i.edgeRef });
				case 'route-write':
					return await svc.routeWrite(p, { ...s, edgeRef: i.edgeRef }, i.fence);
				case 'local-metadata':
					return await svc.recordLocalVersion(
						p,
						i.idempotencyKey,
						{ ...s, keyRef: i.keyRef },
						i.signed,
						i.edgeRef,
						i.fence,
					);
				case 'replicate-metadata':
					return await svc.recordReplica(p, i.idempotencyKey, { ...s, keyRef: i.keyRef }, i.signed);
				case 'read-metadata':
					return await svc.readMetadata(p, { ...s, keyRef: i.keyRef });
			}
		});
	}
}
