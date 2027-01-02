import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, type EntityManager } from '@n8n/db';
import { Service } from '@n8n/di';
import {
	FrozenSdkError,
	NativeFrozenSdkRegistry,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	type FrozenSdkAuthority,
} from 'n8n-core';

import { userHasScopes } from '@/permissions.ee/check-access';

type Principal = { tenantId: string; actorId: string };
@Service()
export class Nrj8nFrozenSdkHost {
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	private async check(
		p: Principal,
		action: 'read' | 'publish' | 'deprecate',
		manager: EntityManager,
	) {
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
			[action === 'read' ? 'project:read' : 'project:manageMembers'],
			false,
			{ projectId: p.tenantId },
			manager,
		);
	}
	async authorizeUser(p: Principal) {
		return this.ready && (await this.check(p, 'read', this.source.manager));
	}
	context(tenant: string) {
		if (!this.ready) throw new FrozenSdkError(503, 'SDK_UNAVAILABLE', 'PostgreSQL required.');
		const source = this.source,
			db = createNrj8nQueryExecutor(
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
		const authority: FrozenSdkAuthority = {
			authorize: async (p, a) =>
				p.tenantId === tenant &&
				(await this.check(p, a, tx?.isTransactionActive ? tx.manager : source.manager)),
		};
		return {
			registry: new NativeFrozenSdkRegistry(db, coordinator, authority),
			rate: new PostgresTenantRateLimiter(db, { capacity: 30, refillPerSecond: 2 }),
		};
	}
}
