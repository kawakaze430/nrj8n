import { Logger } from '@n8n/backend-common';
import { CredentialsFinderService } from '@n8n/backend-services';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	CredentialVaultError, InstanceSettings, NativeOAuthRefreshBroker, Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter, createNrj8nQueryExecutor, type VaultPrincipal,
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
		return this.source.isInitialized && this.source.options.type === 'postgres' &&
			process.env.NRJ8N_F07_OAUTH_BROKER === 'true' && this.oauth.getSsrfBridge() !== undefined;
	}

	private async authorize(p: VaultPrincipal, credentialId: string): Promise<boolean> {
		if (!this.ready) return false;
		const actor = await this.source.manager.findOne(Person, {
			where: { id: p.actorId, disabled: false }, relations: { role: true, authIdentities: true },
		});
		if (!actor || actor.isPending ||
			!(await this.source.manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId }))) return false;
		if (!(await userHasScopes(actor, ['project:update', 'credential:update'], false, { projectId: p.tenantId }, this.source.manager))) return false;
		const credential = await this.finder.findCredentialForUser(credentialId, actor, ['credential:update']);
		if (!credential || credential.usageScope !== 'project' || credential.isResolvable ||
			(credential.type !== 'oAuth2Api' && !this.helper.getParentTypes(credential.type).includes('oAuth2Api'))) return false;
		if ((await this.credentials.findCredentialOwningProject(credentialId))?.id !== p.tenantId) return false;
		try {
			await this.credentials.enforceCredentialUse(credential, { kind: 'user', user: actor }, p.tenantId);
		} catch {
			return false;
		}
		return true;
	}

	context(scheduled = false) {
		if (!this.ready) throw new CredentialVaultError(503, 'OAUTH_BROKER_UNAVAILABLE', 'Native OAuth broker is unavailable.');
		const source = this.source;
		const db = createNrj8nQueryExecutor({
			async query(sql, params) {
				const runner = source.createQueryRunner();
				try {
					return await runner.query(sql, params, true);
				} finally {
					await runner.release();
				}
			},
		}, this.config.tablePrefix);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type, tablePrefix: this.config.tablePrefix,
			createRunner: () => source.createQueryRunner(),
		});
		const broker = new NativeOAuthRefreshBroker(db, coordinator,
			async (p, credentialId) => (!scheduled || (!this.stopped && this.instance.isLeader)) && await this.authorize(p, credentialId),
			async (p, credentialId) => {
				// No alternate token store or caller-supplied endpoint. Native uses
				// credential-scoped policy, SSRF protection and its existing token exchange.
				const result = await this.oauth.refreshOAuth2CredentialById(credentialId, p.tenantId, undefined, {
					userId: p.actorId, authorize: async () => (!scheduled || (!this.stopped && this.instance.isLeader)) && await this.authorize(p, credentialId),
				});
				return result ? { expiresAt: result.expiresAt ?? null } : null;
			},
		);
		return { broker, rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 2 }) };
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
		this.timer = setTimeout(() => { void this.tick(); }, delay);
		this.timer.unref();
	}

	private async tick() {
		try {
			if (!this.ready || this.stopped || !this.instance.isLeader) return;
			await this.context(true).broker.tick(10);
		} catch {
			const now = Date.now();
			if (now - this.lastWarningAt >= 60000) {
				this.lastWarningAt = now;
				this.logger.warn('NRJ8N OAuth broker held; inspect job metadata and current access.');
			}
		} finally {
			this.schedule(1000);
		}
	}
}
