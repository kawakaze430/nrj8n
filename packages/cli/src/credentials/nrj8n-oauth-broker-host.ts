import { Logger } from '@n8n/backend-common';
import { CredentialsFinderService } from '@n8n/backend-services';
import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	SharedCredentials,
	CredentialsEntity,
	type EntityManager,
} from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	CredentialVaultError,
	InstanceSettings,
	NativeOAuthRefreshBroker,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	recordNativeOAuthReceipt,
	type VaultPrincipal,
	oauthCircuitTarget,
	validateNativeOAuthCircuit,
	settleNativeOAuthCircuit,
} from 'n8n-core';

import { CredentialsService } from '@/credentials/credentials.service';
import { CredentialsHelper } from '@/credentials-helper';
import { OauthService } from '@/oauth/oauth.service';
import { userHasScopes } from '@/permissions.ee/check-access';

@Service()
export class Nrj8nOAuthBrokerHost {
	private timer: ReturnType<typeof setTimeout> | undefined;
	private stopped = true;
	private lastWarningAt = 0;

	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly credentials: CredentialsService,
		private readonly finder: CredentialsFinderService,
		private readonly helper: CredentialsHelper,
		private readonly oauth: OauthService,
		private readonly instance: InstanceSettings,
		private readonly logger: Logger,
	) {}

	private get ready() {
		return (
			this.source.isInitialized &&
			this.source.options.type === 'postgres' &&
			process.env.NRJ8N_F07_OAUTH_BROKER === 'true' &&
			this.oauth.getSsrfBridge() !== undefined
		);
	}

	private async authorize(p: VaultPrincipal, credentialId: string): Promise<boolean> {
		if (!this.ready) return false;
		const actor = await this.source.manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!actor ||
			actor.isPending ||
			!(await this.source.manager.existsBy(ProjectRelation, {
				projectId: p.tenantId,
				userId: p.actorId,
			}))
		)
			return false;
		if (
			!(await userHasScopes(
				actor,
				['project:update', 'credential:update'],
				false,
				{ projectId: p.tenantId },
				this.source.manager,
			))
		)
			return false;
		const credential = await this.finder.findCredentialForUser(credentialId, actor, [
			'credential:update',
		]);
		if (
			!credential ||
			credential.usageScope !== 'project' ||
			credential.isResolvable ||
			(credential.type !== 'oAuth2Api' &&
				!this.helper.getParentTypes(credential.type).includes('oAuth2Api'))
		)
			return false;
		if ((await this.credentials.findCredentialOwningProject(credentialId))?.id !== p.tenantId)
			return false;
		try {
			await this.credentials.enforceCredentialUse(
				credential,
				{ kind: 'user', user: actor },
				p.tenantId,
			);
		} catch {
			return false;
		}
		return true;
	}

	private async authorizeTransaction(
		p: VaultPrincipal,
		credentialId: string,
		manager: EntityManager,
	) {
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		const credential = await manager.findOneBy(CredentialsEntity, {
			id: credentialId,
			usageScope: 'project',
			isResolvable: false,
		});
		return (
			!!actor &&
			!actor.isPending &&
			!!credential &&
			(credential.type === 'oAuth2Api' ||
				this.helper.getParentTypes(credential.type).includes('oAuth2Api')) &&
			(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId })) &&
			(await manager.existsBy(SharedCredentials, {
				credentialsId: credentialId,
				projectId: p.tenantId,
				role: 'credential:owner',
			})) &&
			(await userHasScopes(
				actor,
				['project:update', 'credential:update'],
				false,
				{ projectId: p.tenantId },
				manager,
			)) &&
			(await userHasScopes(actor, ['credential:update'], false, { credentialId }, manager))
		);
	}

	context(scheduled = false) {
		if (!this.ready)
			throw new CredentialVaultError(
				503,
				'OAUTH_BROKER_UNAVAILABLE',
				'Native OAuth broker is unavailable.',
			);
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
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.config.tablePrefix,
			createRunner: () => source.createQueryRunner(),
		});
		const broker = new NativeOAuthRefreshBroker(
			db,
			coordinator,
			async (p, credentialId) =>
				(!scheduled || (!this.stopped && this.instance.isLeader)) &&
				(await this.authorize(p, credentialId)),
			async (p, credentialId, jobId, target) => {
				if (!target)
					throw new CredentialVaultError(
						503,
						'OAUTH_CIRCUIT_UNAVAILABLE',
						'OAuth target admission unavailable.',
					);
				// No alternate token store or caller-supplied endpoint. Native uses
				// credential-scoped policy, SSRF protection and its existing token exchange.
				const result = await this.oauth.refreshOAuth2CredentialById(
					credentialId,
					p.tenantId,
					undefined,
					{
						userId: p.actorId,
						authorize: async () =>
							(!scheduled || (!this.stopped && this.instance.isLeader)) &&
							(await this.authorize(p, credentialId)),
						authorizeEndpoint: async (endpoint) => {
							if (
								(scheduled && (this.stopped || !this.instance.isLeader)) ||
								!(await this.authorize(p, credentialId))
							)
								return false;
							const actual = oauthCircuitTarget(p.tenantId, endpoint, this.instance.encryptionKey);
							if (
								actual.targetDigest !== target.targetDigest ||
								actual.endpointDigest !== target.endpointDigest
							)
								return false;
							return await validateNativeOAuthCircuit(db, p, credentialId, jobId, actual);
						},
						onExchangeResult: async (outcome) => {
							const runner = source.createQueryRunner();
							try {
								await runner.connect();
								await runner.startTransaction('READ COMMITTED');
								await settleNativeOAuthCircuit(
									createNrj8nQueryExecutor(runner, this.config.tablePrefix),
									p,
									credentialId,
									jobId,
									target,
									outcome,
								);
								await runner.commitTransaction();
							} catch (error) {
								if (runner.isTransactionActive) await runner.rollbackTransaction();
								throw error;
							} finally {
								await runner.release();
							}
						},
						persistReceipt: async (manager, expiresAt, mode) => {
							const runner = manager.queryRunner;
							if (
								!runner?.isTransactionActive ||
								!this.ready ||
								(scheduled && (this.stopped || !this.instance.isLeader))
							)
								throw new CredentialVaultError(
									503,
									'OAUTH_RECEIPT_UNAVAILABLE',
									'Native credential transaction unavailable.',
								);
							if (!(await this.authorizeTransaction(p, credentialId, manager)))
								throw new CredentialVaultError(
									403,
									'OAUTH_ACCESS_DENIED',
									'OAuth credential access changed.',
								);
							await recordNativeOAuthReceipt(
								createNrj8nQueryExecutor(runner, this.config.tablePrefix),
								p,
								credentialId,
								jobId,
								expiresAt,
								mode,
							);
						},
					},
				);
				return result ? { expiresAt: result.expiresAt ?? null } : null;
			},
			async (p, credentialId) => {
				if (
					(scheduled && (this.stopped || !this.instance.isLeader)) ||
					!(await this.authorize(p, credentialId))
				)
					return null;
				const endpoint = await this.oauth.resolveNativeOAuthBrokerEndpoint(
					credentialId,
					p.tenantId,
					p.actorId,
				);
				return endpoint
					? oauthCircuitTarget(p.tenantId, endpoint, this.instance.encryptionKey)
					: null;
			},
		);
		return {
			broker,
			rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 2 }),
		};
	}

	start() {
		if (!this.ready || !this.stopped) return;
		this.stopped = false;
		this.schedule(1000);
	}

	@OnShutdown()
	stop() {
		this.stopped = true;
		if (this.timer !== undefined) clearTimeout(this.timer);
		this.timer = undefined;
	}

	private schedule(delay: number) {
		if (this.stopped) return;
		this.timer = setTimeout(() => {
			void this.tick();
		}, delay);
		this.timer.unref();
	}

	private async tick() {
		try {
			if (!this.ready || this.stopped || !this.instance.isLeader) return;
			await this.context(true).broker.tick(64, 8);
		} catch {
			const now = Date.now();
			if (now - this.lastWarningAt >= 60000) {
				this.lastWarningAt = now;
				this.logger.warn('NRJ8N OAuth broker held; inspect job metadata and current access.');
			}
		} finally {
			this.schedule(250);
		}
	}
}
