import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, type EntityManager } from '@n8n/db';
import { Service } from '@n8n/di';
import {
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	ZkE2eeVaultService,
	ZkVaultError,
	createNrj8nQueryExecutor,
	type ZkVaultAuthority,
	type ZkVaultPrincipal,
} from 'n8n-core';
import { z } from 'zod';

import { userHasScopes } from '@/permissions.ee/check-access';
import { R08VaultAuthority, R08VaultBindingSchema } from './nrj8n-r08-vault-authority';

const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(R08VaultBindingSchema).min(1).max(100) })
	.strict()
	.refine((c) => new Set(c.bindings.map((b) => b.tenantId)).size === c.bindings.length);
const unavailable = () =>
	new ZkVaultError(503, 'VAULT_AUTHORITY_UNAVAILABLE', 'Vault access unavailable.');
@Service()
export class Nrj8nZkVaultHost {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	private async member(p: ZkVaultPrincipal, write: boolean, manager: EntityManager) {
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!actor ||
			actor.isPending ||
			!(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId }))
		)
			return false;
		return await userHasScopes(
			actor,
			[write ? 'project:manageMembers' : 'project:read'],
			false,
			{ projectId: p.tenantId },
			manager,
		);
	}
	async authorizeUser(p: ZkVaultPrincipal) {
		return this.ready && (await this.member(p, false, this.source.manager));
	}
	context(tenant: string) {
		if (!this.ready) throw unavailable();
		const raw = process.env.NRJ8N_F18_R08_AUTHORITY;
		let parsed: z.infer<typeof Config>;
		try {
			parsed = Config.parse(JSON.parse(raw ?? ''));
		} catch {
			throw unavailable();
		}
		const binding = parsed.bindings.find((b) => b.tenantId === tenant);
		if (!binding) throw new ZkVaultError(403, 'VAULT_ACCESS_DENIED', 'Vault access denied.');
		const source = this.source,
			provider = new R08VaultAuthority(binding);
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
		let tx: ReturnType<DataSource['createQueryRunner']> | undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.config.tablePrefix,
			createRunner: () => {
				tx = source.createQueryRunner();
				return tx;
			},
		});
		const manager = () => (tx?.isTransactionActive ? tx.manager : source.manager);
		const authority: ZkVaultAuthority = {
			authorize: async (p, id, action) => {
				if (
					p.tenantId !== tenant ||
					raw !== process.env.NRJ8N_F18_R08_AUTHORITY ||
					!(await this.member(p, action !== 'read', manager()))
				)
					return false;
				return await provider.authorize(p, id, action);
			},
		};
		return {
			service: new ZkE2eeVaultService(db, coordinator, authority),
			rate: new PostgresTenantRateLimiter(db, { capacity: 40, refillPerSecond: 2 }),
		};
	}
}
