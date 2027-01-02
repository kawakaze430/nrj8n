import { DatabaseConfig } from '@n8n/config';
import {
	DataSource,
	Person,
	ProjectRelation,
	SharedCredentials,
	SharedWorkflow,
	type EntityManager,
} from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import type { Scope } from '@n8n/permissions';
import {
	AuthzedRebacService,
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	qualifyNrj8nTable,
	RebacPolicyError,
	type RebacPrincipal,
	type RebacTarget,
	type RebacPolicyAuthorizer,
	type RemoteRebacCheckFn,
	type SqlQueryExecutor,
} from 'n8n-core';
import { createHash } from 'node:crypto';
import { z } from 'zod';

import { userHasScopes } from '@/permissions.ee/check-access';
import { Nrj8nSpiceDbClient } from './nrj8n-spicedb-wire';

const Binding = z
	.object({
		tenantId: z.string().min(1).max(128),
		endpoint: z.string().min(1).max(260),
		tokenEnv: z.string().regex(/^NRJ8N_F09_TOKEN_[A-Z0-9_]{1,64}$/),
		caEnv: z
			.string()
			.regex(/^NRJ8N_F09_CA_[A-Z0-9_]{1,64}$/)
			.optional(),
	})
	.strict();
const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(Binding).max(100) })
	.strict();
type ClientEntry = { identity: string; client: Nrj8nSpiceDbClient };

class ProviderCircuit {
	private readonly table: string;
	constructor(private readonly db: SqlQueryExecutor) {
		this.table = qualifyNrj8nTable(db, 'nrj8n_rebac_provider_circuit_f09');
	}
	async begin(tenant: string) {
		const result = await this.db.query<{ epoch: string }>(
			`INSERT INTO ${this.table} AS c(tenant_id) VALUES($1)
			ON CONFLICT(tenant_id) DO UPDATE SET
				epoch=CASE WHEN c.open_until IS NOT NULL THEN c.epoch+1 ELSE c.epoch END,
				probe_until=CASE WHEN c.open_until IS NOT NULL THEN clock_timestamp()+interval '15 seconds' ELSE NULL END
			WHERE c.open_until IS NULL OR (c.open_until<=clock_timestamp() AND
				(c.probe_until IS NULL OR c.probe_until<=clock_timestamp()))
			RETURNING epoch::text AS epoch`,
			[tenant],
		);
		return result.rows[0]?.epoch ?? null;
	}
	async success(tenant: string, epoch: string) {
		// Closing a successful half-open probe clears history. Ordinary successes
		// must not erase failures inside the 30-second sliding window.
		await this.db.query(
			`UPDATE ${this.table} SET failures=0,failure_times=ARRAY[]::bigint[],open_until=NULL,probe_until=NULL
			WHERE tenant_id=$1 AND epoch=$2::bigint AND open_until IS NOT NULL`,
			[tenant, epoch],
		);
	}
	async failure(tenant: string, epoch: string) {
		await this.db.query(
			`WITH captured AS (
				SELECT floor(EXTRACT(EPOCH FROM clock_timestamp())*1000)::bigint AS at_ms
			), locked AS (
				SELECT c.tenant_id,c.epoch,c.open_until,c.failure_times,captured.at_ms
				FROM ${this.table} c CROSS JOIN captured
				WHERE c.tenant_id=$1 AND c.epoch=$2::bigint FOR UPDATE OF c
			), recent AS (
				SELECT tenant_id,epoch,open_until,
					CASE WHEN open_until IS NOT NULL THEN ARRAY[at_ms]
					ELSE array_append(ARRAY(SELECT stamp FROM unnest(failure_times) AS prior(stamp)
						WHERE stamp>at_ms-30000 ORDER BY stamp),at_ms) END AS times
				FROM locked
			)
			UPDATE ${this.table} c SET failures=cardinality(recent.times),failure_times=recent.times,
				open_until=CASE WHEN recent.open_until IS NOT NULL OR cardinality(recent.times)>=5
					THEN clock_timestamp()+interval '15 seconds' ELSE NULL END,
				epoch=CASE WHEN recent.open_until IS NOT NULL OR cardinality(recent.times)>=5
					THEN c.epoch+1 ELSE c.epoch END,probe_until=NULL
			FROM recent WHERE c.tenant_id=recent.tenant_id AND c.epoch=recent.epoch`,
			[tenant, epoch],
		);
	}
}

@Service()
export class Nrj8nRebacHost {
	private readonly clients = new Map<string, ClientEntry>();
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}

	private async actor(p: RebacPrincipal, manager: EntityManager) {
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
	async authorizeUser(p: RebacPrincipal, manage = false) {
		if (!this.ready) return false;
		const actor = await this.actor(p, this.source.manager);
		return (
			!!actor &&
			(await userHasScopes(actor, [manage ? 'project:manageMembers' : 'project:read'], false, {
				projectId: p.tenantId,
			}))
		);
	}
	private async resource(
		p: RebacPrincipal,
		target: RebacTarget,
		manager: EntityManager,
		manage = false,
	) {
		const actor = await this.actor(p, manager);
		if (!actor) return false;
		if (
			manage &&
			!(await userHasScopes(
				actor,
				['project:manageMembers'],
				false,
				{ projectId: p.tenantId },
				manager,
			))
		)
			return false;
		if (!['read', 'update', 'execute'].includes(target.relation)) return false;
		const write = manage || target.relation === 'update';
		if (target.resourceType === 'workflow') {
			if (
				!(await manager.existsBy(SharedWorkflow, {
					projectId: p.tenantId,
					workflowId: target.resourceId,
				}))
			)
				return false;
			const scope: Scope = write
				? 'workflow:update'
				: target.relation === 'execute'
					? 'workflow:execute'
					: 'workflow:read';
			return await userHasScopes(actor, [scope], false, { workflowId: target.resourceId }, manager);
		}
		if (target.relation === 'execute') return false;
		if (target.resourceType === 'credential') {
			if (
				!(await manager.existsBy(SharedCredentials, {
					projectId: p.tenantId,
					credentialsId: target.resourceId,
				}))
			)
				return false;
			const scope: Scope = write ? 'credential:update' : 'credential:read';
			return await userHasScopes(
				actor,
				[scope],
				false,
				{ credentialId: target.resourceId },
				manager,
			);
		}
		if (target.resourceType === 'project' && target.resourceId === p.tenantId)
			return await userHasScopes(
				actor,
				[write ? 'project:update' : 'project:read'],
				false,
				{ projectId: p.tenantId },
				manager,
			);
		return false;
	}

	private provider(tenant: string): Nrj8nSpiceDbClient | null {
		try {
			const raw = process.env.NRJ8N_F09_AUTHORITY ?? '';
			if (Buffer.byteLength(raw, 'utf8') > 65536) throw new Error('Invalid configuration.');
			const config = Config.parse(JSON.parse(raw)),
				seen = new Set<string>(),
				tokens = new Set<string>();
			let selected: { identity: string; endpoint: string; token: string; ca?: Buffer } | undefined;
			for (const binding of config.bindings) {
				const token = process.env[binding.tokenEnv];
				const ca = binding.caEnv ? process.env[binding.caEnv] : undefined;
				if (
					seen.has(binding.tenantId) ||
					!token ||
					tokens.has(token) ||
					(binding.caEnv && (!ca || Buffer.byteLength(ca, 'utf8') > 65536))
				)
					throw new Error('Invalid configuration.');
				seen.add(binding.tenantId);
				tokens.add(token);
				if (binding.tenantId === tenant)
					selected = {
						endpoint: binding.endpoint,
						token,
						ca: ca ? Buffer.from(ca, 'utf8') : undefined,
						identity: createHash('sha256')
							.update(JSON.stringify([binding.endpoint, token, ca]))
							.digest('hex'),
					};
			}
			// Close channels for removed configuration, and replace changed credentials.
			for (const [id, entry] of this.clients)
				if (!seen.has(id)) {
					entry.client.close();
					this.clients.delete(id);
				}
			if (!selected) return null;
			const existing = this.clients.get(tenant);
			if (existing?.identity === selected.identity) return existing.client;
			existing?.client.close();
			const client = new Nrj8nSpiceDbClient(selected.endpoint, selected.token, selected.ca);
			this.clients.set(tenant, { identity: selected.identity, client });
			return client;
		} catch {
			this.close();
			return null;
		}
	}

	@OnShutdown()
	close() {
		for (const entry of this.clients.values()) entry.client.close();
		this.clients.clear();
	}

	context(tenant: string) {
		if (!this.ready)
			throw new RebacPolicyError('Native ReBAC requires PostgreSQL.', 503, 'REBAC_UNAVAILABLE');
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
		const canManage: RebacPolicyAuthorizer = async (p, target, subject, action) => {
			if (p.tenantId !== tenant || !(await this.resource(p, target, manager(), true))) return false;
			// New restrictions require actual membership. Existing restrictions remain revocable
			// by administrators even after their subject has left.
			return (
				action !== 'create' ||
				!!(await this.actor({ tenantId: tenant, actorId: subject }, manager()))
			);
		};
		const circuit = new ProviderCircuit(db);
		const remote: RemoteRebacCheckFn = async (input, signal) => {
			if (input.tenantId !== tenant || signal.aborted)
				throw new Error('SpiceDB request scope invalid.');
			const client = this.provider(tenant);
			if (!client) throw new Error('SpiceDB provider unavailable.');
			const epoch = await circuit.begin(tenant);
			if (epoch === null || signal.aborted) throw new Error('SpiceDB circuit open.');
			try {
				const result = await client.check(input, signal);
				if (signal.aborted || this.provider(tenant) !== client)
					throw new Error('SpiceDB configuration changed.');
				await circuit.success(tenant, epoch);
				return result;
			} catch {
				await circuit.failure(tenant, epoch);
				throw new Error('SpiceDB authoritative check unavailable.');
			}
		};
		return {
			service: new AuthzedRebacService(
				db,
				coordinator,
				canManage,
				remote,
				async (p, target) => p.tenantId === tenant && (await this.resource(p, target, manager())),
			),
			rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 2 }),
		};
	}
}
