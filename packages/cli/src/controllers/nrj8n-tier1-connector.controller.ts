import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	ProjectRepository,
	SharedCredentialsRepository,
	type AuthenticatedRequest,
} from '@n8n/db';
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
	ConfiguredConnectorAuthority,
	Tier1ConnectorService,
	Tier1ConnectorError,
	ConnectorProtocolError,
	CreateTier1ConnectorSchema,
	UpdateTier1ConnectorSchema,
	SignedConnectorObservationSchema,
	ReserveConnectorRateSchema,
	Nrj8nMutationCoordinator,
	Nrj8nIdempotencyConflict,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	SPOOFABLE_IDENTITY_HEADERS,
} from 'n8n-core';
import { CredentialsFinderService } from '@n8n/backend-services';
const Key = z.string().min(1).max(255);
function normalizedConnectionRef(value: string) {
	const decoded = value.includes('%') ? decodeURIComponent(value) : value;
	if (!/^[A-Za-z0-9_.:/-]{1,160}$/.test(decoded))
		throw new BadRequestError('Invalid connector connection reference.');
	return decoded;
}
const Body = z.discriminatedUnion('action', [
	z
		.object({
			action: z.literal('register'),
			idempotencyKey: Key,
			input: CreateTier1ConnectorSchema,
		})
		.strict(),
	z
		.object({
			action: z.literal('observe'),
			idempotencyKey: Key,
			input: SignedConnectorObservationSchema,
		})
		.strict(),
	z
		.object({
			action: z.literal('reserve'),
			idempotencyKey: Key,
			input: ReserveConnectorRateSchema,
		})
		.strict(),
	z
		.object({
			action: z.literal('deprecate'),
			idempotencyKey: Key,
			input: UpdateTier1ConnectorSchema,
		})
		.strict(),
]);
@RootLevelController('/api/v2/nrj8n/tier1-certified-connector-matrix')
export class Nrj8nTier1ConnectorController {
	constructor(
		private readonly dataSource: DataSource,
		private readonly databaseConfig: DatabaseConfig,
		private readonly projectRepository: ProjectRepository,
		private readonly sharedCredentialsRepository: SharedCredentialsRepository,
		private readonly credentialsFinder: CredentialsFinderService,
	) {}
	private async service(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		work: (svc: Tier1ConnectorService) => Promise<unknown>,
	) {
		for (const [key, value] of Object.entries(req.headers)) {
			if (value !== undefined && SPOOFABLE_IDENTITY_HEADERS.some((h) => h === key.toLowerCase()))
				throw new ForbiddenError('Spoofed identity headers are forbidden.');
		}
		if (!(await this.projectRepository.existsBy({ id: projectId })))
			throw new NotFoundError('Project not found.');
		if (!this.dataSource.isInitialized || this.dataSource.options.type !== 'postgres')
			throw new ServiceUnavailableError('Native connector evidence requires PostgreSQL.');
		let authority: ConfiguredConnectorAuthority;
		try {
			authority = new ConfiguredConnectorAuthority(
				process.env.NRJ8N_CONNECTOR_AUTHORITY ?? '',
				async (person, contract) => {
					if (
						person.actorId !== req.user.id ||
						person.tenantId !== projectId ||
						contract.workspaceId !== projectId
					)
						return false;
					if (
						!(await this.sharedCredentialsRepository.existsBy({
							projectId,
							credentialsId: contract.credentialRef,
						}))
					)
						return false;
					const allowed = await this.credentialsFinder.findCredentialIdsWithScopeForUser(
						[contract.credentialRef],
						req.user,
						['credential:read'],
						{ ignoreGlobalOverride: true, excludeSeeOnlyRoles: true },
					);
					return allowed.has(contract.credentialRef);
				},
			);
		} catch {
			throw new ServiceUnavailableError('Native connector certifier is not configured.');
		}
		const source = this.dataSource;
		// Do not hold a pool connection while the native credential finder
		// performs its own permission queries or the mutation starts.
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
			this.databaseConfig.tablePrefix,
		);
		try {
			const limit = await new PostgresTenantRateLimiter(db, {
				capacity: 120,
				refillPerSecond: 2,
			}).consume(projectId, 'connector-certification:api');
			if (!limit.allowed) {
				res.setHeader('Retry-After', String(limit.retryAfterSeconds));
				throw new TooManyRequestsError('Connector evidence API rate exceeded.');
			}
			res.setHeader('Cache-Control', 'no-store');
			return await work(
				new Tier1ConnectorService(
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
			if (error instanceof Tier1ConnectorError) {
				if (error.statusCode === 404) throw new NotFoundError('Connector connection unavailable.');
				if (error.statusCode === 503) throw new ServiceUnavailableError(error.message);
				if (error.statusCode === 429) throw new TooManyRequestsError(error.message);
				throw new ConflictError(error.message);
			}
			if (error instanceof ConnectorProtocolError || error instanceof Nrj8nIdempotencyConflict)
				throw new ConflictError(error.message);
			if (error instanceof z.ZodError)
				throw new BadRequestError('Invalid connector evidence schema.');
			throw error;
		}
	}
	@Get('/:projectId/:connectionRef')
	@ProjectScope('project:read')
	async health(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('connectionRef') connectionRef: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			async (svc) =>
				await svc.health(
					{ tenantId: projectId, actorId: req.user.id },
					{ workspaceId: projectId, connectionRef: normalizedConnectionRef(connectionRef) },
				),
		);
	}
	@Get('/:projectId/nightly/:runId')
	@ProjectScope('project:read')
	async nightly(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('runId') runId: string,
	): Promise<unknown> {
		return await this.service(
			req,
			res,
			projectId,
			async (svc) =>
				await svc.nightly({ tenantId: projectId, actorId: req.user.id }, projectId, runId),
		);
	}
	@Post('/:projectId/:connectionRef')
	@ProjectScope('project:update')
	async post(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('connectionRef') connectionRef: string,
	): Promise<unknown> {
		const parsed = Body.safeParse(req.body);
		if (!parsed.success) throw new BadRequestError('Invalid connector evidence schema.');
		const i = parsed.data,
			p = { tenantId: projectId, actorId: req.user.id },
			s = { workspaceId: projectId, connectionRef: normalizedConnectionRef(connectionRef) };
		return await this.service(req, res, projectId, async (svc) => {
			switch (i.action) {
				case 'register':
					if (i.input.workspaceId !== projectId || i.input.connectionRef !== s.connectionRef)
						throw new NotFoundError('Connector connection unavailable.');
					return await svc.create(p, i.idempotencyKey, i.input);
				case 'observe':
					return await svc.recordObservation(p, i.idempotencyKey, s, i.input);
				case 'reserve':
					return await svc.reserve(p, i.idempotencyKey, s, i.input);
				case 'deprecate':
					return await svc.update(p, i.idempotencyKey, s, i.input);
			}
		});
	}
}
