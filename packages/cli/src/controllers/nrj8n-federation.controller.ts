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
	ConfiguredFederationAuthority,
	FederatedSharingService,
	FederatedSharingError,
	FederationProtocolError,
	CreateFederationLinkSchema,
	PublishFederationListingSchema,
	UpdateFederationLinkSchema,
	RequestFederationAccessSchema,
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';

const Key = z.string().min(1).max(255),
	Id = z.string().uuid();
const Body = z.discriminatedUnion('action', [
	z
		.object({
			action: z.literal('publish'),
			idempotencyKey: Key,
			input: PublishFederationListingSchema,
		})
		.strict(),
	z
		.object({ action: z.literal('accept'), idempotencyKey: Key, input: CreateFederationLinkSchema })
		.strict(),
	z.object({ action: z.literal('read-link'), linkId: Id }).strict(),
	z
		.object({
			action: z.literal('transition-link'),
			idempotencyKey: Key,
			linkId: Id,
			input: UpdateFederationLinkSchema,
		})
		.strict(),
	z.object({ action: z.literal('revoke-listing'), idempotencyKey: Key }).strict(),
	z
		.object({
			action: z.literal('request-access'),
			idempotencyKey: Key,
			linkId: Id,
			input: RequestFederationAccessSchema,
		})
		.strict(),
]);
@RootLevelController('/api/v2/nrj8n/cross-org-federated-sharing-data-marketplace')
export class Nrj8nFederationController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
	) {}
	private async service(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		work: (service: FederatedSharingService) => Promise<unknown>,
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
			throw new ServiceUnavailableError('Federation requires PostgreSQL.');
		let authority: ConfiguredFederationAuthority;
		try {
			authority = new ConfiguredFederationAuthority(process.env.NRJ8N_FEDERATION_AUTHORITY ?? '');
		} catch {
			throw new ServiceUnavailableError('Native federation authority not configured.');
		}
		// Do not hold a pool connection while a service starts a separate
		// mutation transaction or checks native permissions. Concurrent
		// requests (and single-connection deployments) must not starve it.
		const db = createNrj8nQueryExecutor(
			{
				query: async (sql, params, useStructuredResult) => {
					const runner = this.dataSource.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			this.databaseConfig.tablePrefix,
		);
		try {
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 60,
				refillPerSecond: 1,
			}).consume(projectId, 'federation:api');
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Federation API rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new FederatedSharingService(
					db,
					new Nrj8nMutationCoordinator({
						databaseType: this.dataSource.options.type,
						createRunner: () => this.dataSource.createQueryRunner(),
						tablePrefix: this.databaseConfig.tablePrefix,
					}),
					authority,
				),
			);
		} catch (error) {
			if (error instanceof FederatedSharingError) {
				if (error.statusCode === 404) throw new NotFoundError('Federation resource unavailable.');
				if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof FederationProtocolError || error instanceof Nrj8nIdempotencyConflict)
				throw new ConflictError(error.message);
			if (error instanceof z.ZodError)
				throw new BadRequestError('Invalid federation request schema.');
			throw error;
		}
	}
	@Get('/:projectId/:ownerTenantId/:listingId')
	@ProjectScope('project:read')
	async catalog(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('ownerTenantId') ownerTenantId: string,
		@Param('listingId') listingId: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			async (svc) =>
				await svc.catalog(
					{ tenantId: projectId, actorId: req.user.id },
					{ ownerTenantId, listingId },
				),
		);
	}
	@Post('/:projectId/:ownerTenantId/:listingId')
	@ProjectScope('project:update')
	async post(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('ownerTenantId') ownerTenantId: string,
		@Param('listingId') listingId: string,
	): Promise<unknown> {
		const parsed = Body.safeParse(req.body);
		if (!parsed.success) throw new BadRequestError('Invalid federation request schema.');
		const i = parsed.data,
			p = { tenantId: projectId, actorId: req.user.id },
			s = { ownerTenantId, listingId };
		return await this.service(req, res, projectId, async (svc) => {
			switch (i.action) {
				case 'publish':
					if (
						i.input.listing.body.ownerTenantId !== ownerTenantId ||
						i.input.listing.body.listingId !== listingId ||
						i.input.listing.body.workspaceId !== projectId
					)
						throw new NotFoundError('Federation resource unavailable.');
					return await svc.publish(p, i.idempotencyKey, i.input);
				case 'accept':
					if (
						i.input.acceptance.body.ownerTenantId !== ownerTenantId ||
						i.input.acceptance.body.listingId !== listingId ||
						i.input.acceptance.body.partnerWorkspaceId !== projectId
					)
						throw new NotFoundError('Federation resource unavailable.');
					return await svc.create(p, i.idempotencyKey, i.input);
				case 'read-link':
					return await svc.getById(p, { ...s, linkId: i.linkId });
				case 'transition-link':
					return await svc.update(p, i.idempotencyKey, { ...s, linkId: i.linkId }, i.input);
				case 'revoke-listing':
					return await svc.revokeListing(p, i.idempotencyKey, s);
				case 'request-access':
					return await svc.requestAccess(p, i.idempotencyKey, { ...s, linkId: i.linkId }, i.input);
			}
		});
	}
}
