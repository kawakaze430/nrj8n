import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	ProjectRepository,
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
import type { Scope } from '@n8n/permissions';
import type { Response } from 'express';
import { Readable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';
import {
	CredentialVaultError,
	CredentialVaultService,
	CreateCredentialVaultSchema,
	UpdateCredentialVaultSchema,
	Nrj8nIdempotencyConflict,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	SPOOFABLE_IDENTITY_HEADERS,
	createNrj8nQueryExecutor,
	type VaultAction,
	type VaultPrincipal,
} from 'n8n-core';

import { Nrj8nOAuthBrokerHost } from '@/credentials/nrj8n-oauth-broker-host';
import { ConfiguredNrj8nVaultKeys } from '@/credentials/nrj8n-vault-key-provider';
import { userHasScopes } from '@/permissions.ee/check-access';

const Base = '/api/v2/nrj8n/credential-vault-oauth-broker';
const Id = z.string().uuid();
const Create = z
	.object({ schemaVersion: z.literal(1), credential: CreateCredentialVaultSchema })
	.strict();
const Update = z
	.object({ schemaVersion: z.literal(1), credential: UpdateCredentialVaultSchema })
	.strict();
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
			.regex(/^(?:0|[1-9][0-9]{0,6})$/)
			.transform(Number)
			.optional(),
	})
	.strict();
const scopeForAction: Record<Exclude<VaultAction, 'use'>, Scope> = {
	create: 'credential:create',
	read: 'credential:read',
	rotate: 'credential:update',
	revoke: 'credential:delete',
};

const activeStreams = new Map<string, number>();
function reserveStream(p: VaultPrincipal) {
	const keys = ['global', 'project:' + p.tenantId, 'actor:' + p.tenantId + ':' + p.actorId];
	const limits = [128, 16, 4];
	if (keys.some((key, index) => (activeStreams.get(key) ?? 0) >= limits[index])) {
		throw new TooManyRequestsError('Too many credential progress connections.');
	}
	for (const key of keys) activeStreams.set(key, (activeStreams.get(key) ?? 0) + 1);
	let released = false;
	return () => {
		if (released) return;
		released = true;
		for (const key of keys) {
			const next = (activeStreams.get(key) ?? 1) - 1;
			if (next === 0) activeStreams.delete(key);
			else activeStreams.set(key, next);
		}
	};
}

function validateId(id: string) {
	if (!Id.safeParse(id).success) throw new BadRequestError('Invalid vault credential ID.');
}

@RootLevelController(Base)
export class Nrj8nCredentialVaultController {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly projects: ProjectRepository,
		private readonly oauthBroker: Nrj8nOAuthBrokerHost,
	) {}

	private async projectAccess(
		p: VaultPrincipal,
		action: VaultAction,
		manager: EntityManager = this.source.manager,
		sessionGeneration?: number,
	): Promise<boolean> {
		// This management route never resolves decrypted bytes for a workflow or API caller.
		if (action === 'use') return false;
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!actor ||
			actor.isPending ||
			(sessionGeneration !== undefined && actor.sessionGeneration !== sessionGeneration) ||
			!(await manager.existsBy(ProjectRelation, {
				projectId: p.tenantId,
				userId: p.actorId,
			}))
		)
			return false;
		return await userHasScopes(
			actor,
			['project:update', scopeForAction[action]],
			false,
			{ projectId: p.tenantId },
			manager,
		);
	}

	private mapError(error: unknown): never {
		if (error instanceof CredentialVaultError) {
			if (error.statusCode === 400) throw new BadRequestError(error.message);
			if (error.statusCode === 403) throw new ForbiddenError(error.message);
			if (error.statusCode === 404) throw new NotFoundError(error.message);
			if (error.statusCode === 409)
				throw new ConflictError(error.message, undefined, { code: error.code });
			throw new ServiceUnavailableError('Credential vault is unavailable.');
		}
		if (error instanceof Nrj8nIdempotencyConflict) {
			throw new ConflictError(error.message, undefined, { code: error.code });
		}
		if (error instanceof z.ZodError || error instanceof RangeError)
			throw new BadRequestError('Invalid credential vault request.');
		// Do not pass driver, provider, keyring or credential exception details into the HTTP logger.
		if (
			error instanceof NotFoundError ||
			error instanceof ForbiddenError ||
			error instanceof TooManyRequestsError ||
			error instanceof BadRequestError ||
			error instanceof ServiceUnavailableError
		)
			throw error;
		throw new ServiceUnavailableError('Credential vault is unavailable.');
	}

	private key(req: AuthenticatedRequest) {
		const key = req.headers['idempotency-key'];
		const count = req.rawHeaders.filter(
			(value, index) => index % 2 === 0 && value.toLowerCase() === 'idempotency-key',
		).length;
		if (
			typeof key !== 'string' ||
			!key.trim() ||
			Buffer.byteLength(key, 'utf8') > 255 ||
			key.includes('\0') ||
			count !== 1
		) {
			throw new BadRequestError('Exactly one valid Idempotency-Key required.');
		}
		return key;
	}

	private async run<T>(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		action: VaultAction,
		work: (service: CredentialVaultService, p: VaultPrincipal) => Promise<T>,
	): Promise<T> {
		for (const [header, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			) {
				throw new ForbiddenError('Spoofed identity headers forbidden.');
			}
		}
		const p = { tenantId: projectId, actorId: req.user.id };
		if (!this.source.isInitialized || this.source.options.type !== 'postgres')
			throw new ServiceUnavailableError('Credential vault requires PostgreSQL.');
		if (!(await this.projects.existsBy({ id: projectId })))
			throw new NotFoundError('Project not found.');
		if (
			!(await this.projectAccess(
				p,
				action,
				this.source.manager,
				(req.user as Person).sessionGeneration,
			))
		)
			throw new ForbiddenError('Project credential management denied.');
		res.setHeader('Cache-Control', 'no-store');
		try {
			const keys = new ConfiguredNrj8nVaultKeys(
				process.env.NRJ8N_F07_KEYRING ?? '',
				(name) => process.env[name],
			);
			if (!keys.hasTenant(projectId))
				throw new ServiceUnavailableError('Credential vault not configured for this project.');
			const source = this.source;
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
			const rate = await new PostgresTenantRateLimiter(db, {
				capacity: 60,
				refillPerSecond: 2,
			}).consume(projectId, 'f07:vault');
			if (!rate.allowed) {
				res.setHeader('Retry-After', String(rate.retryAfterSeconds));
				throw new TooManyRequestsError('Credential vault request rate exceeded.');
			}
			let transactionRunner: ReturnType<DataSource['createQueryRunner']> | undefined;
			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => {
					transactionRunner = source.createQueryRunner();
					return transactionRunner;
				},
				tablePrefix: this.config.tablePrefix,
			});
			const requestKey = keys.requestKey();
			try {
				const service = new CredentialVaultService(
					db,
					coordinator,
					async (principal, provider, _id, requestedAction) =>
						principal.tenantId === projectId &&
						principal.actorId === req.user.id &&
						// Revocation and existing metadata remain available when writes to a
						// provider have been disabled. Key outage never permits decryption.
						(requestedAction === 'revoke' ||
							requestedAction === 'read' ||
							keys.allowsProvider(projectId, provider)) &&
						(await this.projectAccess(
							principal,
							requestedAction,
							transactionRunner?.isTransactionActive ? transactionRunner.manager : source.manager,
							(req.user as Person).sessionGeneration,
						)),
					keys,
					requestKey,
				);
				let streamOwnsService = false;
				try {
					const result = await work(service, p);
					if (result instanceof Readable) {
						const dispose = () => {
							res.off('close', dispose);
							service.dispose();
						};
						result.once('end', dispose);
						result.once('close', dispose);
						res.once('close', dispose);
						streamOwnsService = true;
					}
					return result;
				} finally {
					if (!streamOwnsService) service.dispose();
				}
			} finally {
				requestKey.fill(0);
			}
		} catch (error) {
			return this.mapError(error);
		}
	}

	@Get('/:projectId/vault')
	@ProjectScope('project:update')
	async list(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const page = Page.safeParse(req.query);
		if (!page.success) throw new BadRequestError('Invalid vault page.');
		return await this.run(req, res, projectId, 'read', async (service, p) => ({
			schemaVersion: 1,
			items: await service.list(p, page.data.limit, page.data.offset),
		}));
	}

	@Post('/:projectId/vault')
	@ProjectScope('project:update')
	async create(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
	): Promise<unknown> {
		const input = Create.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid versioned credential vault request.');
		const key = this.key(req);
		return await this.run(req, res, projectId, 'create', async (service, p) => {
			const created = await service.create(p, key, input.data.credential);
			res.status(created.deduplicated ? 200 : 201);
			return { schemaVersion: 1, ...created.result, deduplicated: created.deduplicated };
		});
	}

	@Get('/:projectId/vault/:id')
	@ProjectScope('project:update')
	async read(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validateId(id);
		return await this.run(req, res, projectId, 'read', async (service, p) => {
			const metadata = await service.getById(p, id);
			if (!metadata) throw new NotFoundError('Vault credential not found.');
			return { schemaVersion: 1, ...metadata };
		});
	}

	@Patch('/:projectId/vault/:id')
	@ProjectScope('project:update')
	async update(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validateId(id);
		const input = Update.safeParse(req.body);
		if (!input.success) throw new BadRequestError('Invalid versioned credential update.');
		const key = this.key(req);
		return await this.run(req, res, projectId, input.data.credential.action, async (service, p) => {
			const result = await service.update(p, id, key, input.data.credential);
			if (!result) throw new NotFoundError('Vault credential not found.');
			return { schemaVersion: 1, ...result.result, deduplicated: result.deduplicated };
		});
	}

	@Get('/:projectId/vault/:id/progress')
	@ProjectScope('project:update')
	async progress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validateId(id);
		return await this.run(req, res, projectId, 'read', async (service, p) => {
			if (!(await service.getById(p, id))) throw new NotFoundError('Vault credential not found.');
			const release = reserveStream(p);
			const abort = new AbortController();
			const close = () => {
				abort.abort();
				release();
			};
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('X-Accel-Buffering', 'no');
			res.once('close', close);
			async function* frames() {
				const deadline = Date.now() + 15000;
				let previous = 0;
				try {
					while (Date.now() < deadline && !abort.signal.aborted) {
						const current = await service.getById(p, id);
						if (!current) return;
						if (current.version !== previous) {
							previous = current.version;
							yield 'id: ' +
								previous +
								'\nevent: progress\ndata: ' +
								JSON.stringify({ schemaVersion: 1, ...current }) +
								'\n\n';
						} else yield ': heartbeat\n\n';
						if (current.status === 'revoked') return;
						await sleep(1000, undefined, { signal: abort.signal });
					}
				} catch {
					// Access may be revoked mid-stream; close without leaking details.
					return;
				} finally {
					res.off('close', close);
					release();
				}
			}
			return Readable.from(frames());
		});
	}

	private async oauthRequest(
		req: AuthenticatedRequest,
		res: Response,
		projectId: string,
		credentialId: string,
	) {
		if (!/^[A-Za-z0-9_-]{1,128}$/.test(credentialId))
			throw new BadRequestError('Invalid native credential ID.');
		for (const [header, value] of Object.entries(req.headers)) {
			if (
				value !== undefined &&
				SPOOFABLE_IDENTITY_HEADERS.some((name) => name === header.toLowerCase())
			) {
				throw new ForbiddenError('Spoofed identity headers forbidden.');
			}
		}
		if (!(await this.projects.existsBy({ id: projectId })))
			throw new NotFoundError('Project not found.');
		const p = { tenantId: projectId, actorId: req.user.id };
		if (
			!(await this.projectAccess(
				p,
				'rotate',
				this.source.manager,
				(req.user as Person).sessionGeneration,
			))
		)
			throw new ForbiddenError('Project credential management denied.');
		const { broker, rate } = this.oauthBroker.context();
		const admission = await rate.consume(projectId, 'f07:oauth');
		if (!admission.allowed) {
			res.setHeader('Retry-After', String(admission.retryAfterSeconds));
			throw new TooManyRequestsError('OAuth broker rate exceeded.');
		}
		res.setHeader('Cache-Control', 'no-store');
		return { broker, p };
	}

	@Post('/:projectId/oauth/:credentialId/refresh')
	@ProjectScope('credential:update')
	async enqueueOAuth(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('credentialId') credentialId: string,
	): Promise<unknown> {
		if (
			!z
				.object({ schemaVersion: z.literal(1) })
				.strict()
				.safeParse(req.body).success
		)
			throw new BadRequestError('Invalid versioned refresh request.');
		const key = this.key(req);
		try {
			const { broker, p } = await this.oauthRequest(req, res, projectId, credentialId);
			const job = await broker.enqueue(p, credentialId, key);
			res.status(job.deduplicated ? 200 : 202);
			return { schemaVersion: 1, ...job.result, deduplicated: job.deduplicated };
		} catch (error) {
			return this.mapError(error);
		}
	}

	@Get('/:projectId/oauth/:credentialId/jobs/:id')
	@ProjectScope('credential:update')
	async readOAuth(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('credentialId') credentialId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validateId(id);
		try {
			const { broker, p } = await this.oauthRequest(req, res, projectId, credentialId);
			const job = await broker.get(p, credentialId, id);
			if (!job) throw new NotFoundError('OAuth job not found.');
			return { schemaVersion: 1, ...job };
		} catch (error) {
			return this.mapError(error);
		}
	}

	@Get('/:projectId/oauth/:credentialId/jobs/:id/progress')
	@ProjectScope('credential:update')
	async oauthProgress(
		req: AuthenticatedRequest,
		res: Response,
		@Param('projectId') projectId: string,
		@Param('credentialId') credentialId: string,
		@Param('id') id: string,
	): Promise<unknown> {
		validateId(id);
		try {
			const { broker, p } = await this.oauthRequest(req, res, projectId, credentialId);
			if (!(await broker.get(p, credentialId, id))) throw new NotFoundError('OAuth job not found.');
			const release = reserveStream(p);
			const abort = new AbortController();
			const close = () => {
				abort.abort();
				release();
			};
			res.once('close', close);
			res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
			res.setHeader('X-Accel-Buffering', 'no');
			async function* frames() {
				const deadline = Date.now() + 15000;
				let version = 0;
				try {
					while (!abort.signal.aborted && Date.now() < deadline) {
						const job = await broker.get(p, credentialId, id);
						if (!job) return;
						if (job.version !== version) {
							version = job.version;
							yield 'id: ' +
								version +
								'\nevent: progress\ndata: ' +
								JSON.stringify({ schemaVersion: 1, ...job }) +
								'\n\n';
						} else yield ': heartbeat\n\n';
						if (job.status !== 'queued' && job.status !== 'running') return;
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
			return this.mapError(error);
		}
	}
}
