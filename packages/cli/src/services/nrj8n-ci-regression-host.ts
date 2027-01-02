import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, type EntityManager } from '@n8n/db';
import { Service } from '@n8n/di';
import {
	CiRegressionError,
	CiRegressionService,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	createNrj8nQueryExecutor,
	type CiRegressionAuthority,
} from 'n8n-core';

import { userHasScopes } from '@/permissions.ee/check-access';
import { GithubCiEvidenceAuthority } from './nrj8n-github-ci-authority';

type Principal = { tenantId: string; actorId: string };
const unavailable = () =>
	new CiRegressionError(503, 'CI_AUTHORITY_UNAVAILABLE', 'Native CI evidence unavailable.');
const denied = () => new CiRegressionError(403, 'CI_ACCESS_DENIED', 'CI repository access denied.');

@Service()
export class Nrj8nCiRegressionHost {
	constructor(
		private readonly source: DataSource,
		private readonly databaseConfig: DatabaseConfig,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	private authority() {
		try {
			return new GithubCiEvidenceAuthority(
				process.env.NRJ8N_F15_AUTHORITY ?? '',
				(name) => process.env[name],
			);
		} catch {
			throw unavailable();
		}
	}
	private async member(p: Principal, manager: EntityManager) {
		const actor = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!actor ||
			actor.isPending ||
			!(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId }))
		)
			return null;
		return actor;
	}
	async authorizeUser(p: Principal) {
		if (!this.ready) return false;
		const actor = await this.member(p, this.source.manager);
		return (
			!!actor && (await userHasScopes(actor, ['project:read'], false, { projectId: p.tenantId }))
		);
	}
	context(tenant: string) {
		if (!this.ready) throw unavailable();
		const source = this.source,
			raw = process.env.NRJ8N_F15_AUTHORITY,
			authority = this.authority();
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
		let tx: ReturnType<DataSource['createQueryRunner']> | undefined;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			tablePrefix: this.databaseConfig.tablePrefix,
			createRunner: () => {
				tx = source.createQueryRunner();
				return tx;
			},
		});
		const manager = () => (tx?.isTransactionActive ? tx.manager : source.manager);
		const authorize: CiRegressionAuthority['authorize'] = async (p, repo, action) => {
			if (
				p.tenantId !== tenant ||
				process.env.NRJ8N_F15_AUTHORITY !== raw ||
				!(await authority.authorize(p, repo, action))
			)
				return false;
			const actor = await this.member(p, manager());
			if (!actor) return false;
			return await userHasScopes(
				actor,
				[action === 'read' ? 'project:read' : 'project:manageMembers'],
				false,
				{ projectId: tenant },
				manager(),
			);
		};
		const mounted: CiRegressionAuthority = {
			authorize,
			readRun: async (p, input) => {
				if (!(await authorize(p, input.repositoryRef, 'capture'))) throw denied();
				return await authority.readRun(p, input);
			},
			readPolicy: async (p, repo, id) => {
				if (!(await authorize(p, repo, 'capture'))) throw denied();
				return await authority.readPolicy(p, repo, id);
			},
			resolveSigner: async (p, id) => await authority.resolveSigner(p, id),
		};
		return {
			service: new CiRegressionService(db, coordinator, mounted),
			rate: new PostgresTenantRateLimiter(db, { capacity: 20, refillPerSecond: 1 }),
		};
	}
}
