import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, type EntityManager } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	StoragePartitionError,
	StoragePartitionService,
	createNrj8nQueryExecutor,
	type StoragePartitionAuthority,
	type StorageBackupTarget,
} from 'n8n-core';
import { z } from 'zod';

import { userHasScopes } from '@/permissions.ee/check-access';
import {
	StorageObjectStore,
	StorageProviderSchema,
	providerBindingDigest,
} from './nrj8n-storage-object-store';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Action = z.enum(['create', 'read', 'write', 'policy', 'backup', 'restore']);
const Dataset = z
	.object({
		datasetRef: Ref,
		keyRefs: z.array(Ref).min(1).max(100),
		profiles: z.array(Ref).min(1).max(30),
		grants: z
			.array(z.object({ actorId: Ref, actions: z.array(Action).min(1).max(6) }).strict())
			.min(1)
			.max(200),
	})
	.strict();
const Binding = z
	.object({
		tenantId: Ref,
		workerActorId: Ref.optional(),
		datasets: z.array(Dataset).min(1).max(100),
		profiles: z
			.array(z.object({ profileRef: Ref, provider: StorageProviderSchema }).strict())
			.min(1)
			.max(30),
	})
	.strict();
const Config = z
	.object({ schemaVersion: z.literal(1), bindings: z.array(Binding).min(1).max(50) })
	.strict()
	.superRefine((c, ctx) => {
		const unique = (a: string[]) => new Set(a).size === a.length;
		if (!unique(c.bindings.map((b) => b.tenantId)))
			ctx.addIssue({ code: 'custom', message: 'Duplicate tenant binding.' });
		for (const b of c.bindings) {
			if (
				!unique(b.datasets.map((d) => d.datasetRef)) ||
				!unique(b.profiles.map((p) => p.profileRef))
			)
				ctx.addIssue({ code: 'custom', message: 'Duplicate dataset or profile.' });
			for (const d of b.datasets) {
				if (
					!unique(d.keyRefs) ||
					!unique(d.profiles) ||
					!unique(d.grants.map((g) => g.actorId)) ||
					d.profiles.some((ref) => !b.profiles.some((p) => p.profileRef === ref)) ||
					d.grants.some((g) => !unique(g.actions))
				)
					ctx.addIssue({ code: 'custom', message: 'Invalid dataset binding.' });
			}
		}
	});
type Principal = { tenantId: string; actorId: string };
type ActionName = z.infer<typeof Action>;
const denied = () =>
	new StoragePartitionError(403, 'STORAGE_ACCESS_DENIED', 'Dataset permission denied.');
const unavailable = () =>
	new StoragePartitionError(
		503,
		'STORAGE_UNAVAILABLE',
		'Native storage configuration unavailable.',
	);
@Service()
export class Nrj8nStoragePartitionHost {
	private readonly store = new StorageObjectStore();
	private timer: ReturnType<typeof setTimeout> | undefined;
	private stopped = true;
	private lastWarning = 0;
	private workerOffset = 0;
	constructor(
		private readonly source: DataSource,
		private readonly config: DatabaseConfig,
		private readonly instance: InstanceSettings,
		private readonly logger: Logger,
	) {}
	get ready() {
		return this.source.isInitialized && this.source.options.type === 'postgres';
	}
	private bindings() {
		try {
			return Config.parse(JSON.parse(process.env.NRJ8N_F17_STORAGE_AUTHORITY ?? ''));
		} catch {
			throw unavailable();
		}
	}
	private async member(p: Principal, write: boolean, manager: EntityManager) {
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
	async authorizeUser(p: Principal) {
		return this.ready && (await this.member(p, false, this.source.manager));
	}
	context(tenantId: string, scheduled = false) {
		if (!this.ready) throw unavailable();
		const raw = process.env.NRJ8N_F17_STORAGE_AUTHORITY,
			source = this.source,
			binding = this.bindings().bindings.find((b) => b.tenantId === tenantId);
		if (!binding) throw denied();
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
		const scope = (p: Principal) =>
			p.tenantId === tenantId &&
			raw === process.env.NRJ8N_F17_STORAGE_AUTHORITY &&
			(!scheduled || (!this.stopped && this.instance.isLeader));
		const grant = (p: Principal, d: string, a?: ActionName) =>
			binding.datasets
				.find((x) => x.datasetRef === d)
				?.grants.some(
					(g) => g.actorId === p.actorId && (a === undefined || g.actions.includes(a)),
				) === true;
		const auth: StoragePartitionAuthority = {
			authorize: async (p, w, d, a) =>
				scope(p) &&
				w === tenantId &&
				grant(p, d, a) &&
				(await this.member(p, a !== 'read', manager())),
			authorizeWorker: async (p) =>
				scope(p) && binding.workerActorId === p.actorId && (await this.member(p, true, manager())),
			authorizeKey: async (p, d, k) =>
				scope(p) &&
				grant(p, d) &&
				binding.datasets.some((x) => x.datasetRef === d && x.keyRefs.includes(k)) &&
				(await this.member(p, false, manager())),
			resolveTarget: async (p, w, ref, d) => {
				if (
					!d ||
					!scope(p) ||
					w !== tenantId ||
					!grant(p, d) ||
					!binding.datasets.some((x) => x.datasetRef === d && x.profiles.includes(ref)) ||
					!(await this.member(p, false, manager()))
				)
					return null;
				const profile = binding.profiles.find((x) => x.profileRef === ref);
				return profile
					? {
							tenantId,
							workspaceId: w,
							profileRef: ref,
							storeRef: 'provider:' + providerBindingDigest(profile.provider),
						}
					: null;
			},
			readObject: async (p, target, key) => {
				const profile = await checkedProfile(p, target);
				return await this.store.read(profile.provider, tenantId, key);
			},
			putIfAbsent: async (p, target, key, bytes, digest) => {
				const profile = await checkedProfile(p, target);
				return await this.store.put(profile.provider, tenantId, key, bytes, digest);
			},
		};
		const checkedProfile = async (p: Principal, target: StorageBackupTarget) => {
			const profile = binding.profiles.find((x) => x.profileRef === target.profileRef);
			if (
				!scope(p) ||
				!profile ||
				target.tenantId !== tenantId ||
				target.workspaceId !== tenantId ||
				target.storeRef !== 'provider:' + providerBindingDigest(profile.provider) ||
				!binding.datasets.some(
					(d) =>
						d.profiles.includes(target.profileRef) &&
						(grant(p, d.datasetRef, 'backup') || grant(p, d.datasetRef, 'restore')),
				) ||
				!(await this.member(p, true, manager()))
			)
				throw denied();
			return profile;
		};
		return {
			service: new StoragePartitionService(db, coordinator, auth),
			rate: new PostgresTenantRateLimiter(db, { capacity: 60, refillPerSecond: 2 }),
		};
	}
	start() {
		if (!this.ready || !process.env.NRJ8N_F17_STORAGE_AUTHORITY || !this.stopped) return;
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
			const configured = this.bindings().bindings.filter((b) => b.workerActorId);
			if (!configured.length) return;
			const b = configured[this.workerOffset++ % configured.length],
				actorId = b.workerActorId;
			if (!actorId) return;
			const p = { tenantId: b.tenantId, actorId },
				service = this.context(b.tenantId, true).service;
			// Provisions only current and next UTC month; older backfill requires an explicit authorized worker request.
			const now = new Date(),
				month = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
			for (let n = 0; n < 2; n++) {
				await service.provisionMonth(p, month.toISOString().slice(0, 10));
				month.setUTCMonth(month.getUTCMonth() + 1);
			}
			await service.dispatchBackup(p);
		} catch {
			const now = Date.now();
			if (now - this.lastWarning >= 60000) {
				this.lastWarning = now;
				this.logger.warn(
					'NRJ8N storage worker held; inspect current authorization and backup status.',
				);
			}
		} finally {
			this.schedule(5000);
		}
	}
}
