import { createHash } from 'node:crypto';
import { Logger } from '@n8n/backend-common';
import { DatabaseConfig } from '@n8n/config';
import { DataSource, Person, ProjectRelation, type EntityManager } from '@n8n/db';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import {
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresTenantRateLimiter,
	StripeBillingError,
	StripeBillingService,
	createNrj8nQueryExecutor,
	type StripeBillingAuthority,
	type StripePriceBinding,
} from 'n8n-core';
import { z } from 'zod';
import { userHasScopes } from '@/permissions.ee/check-access';
import { F11SignerSchema, readF11BillingFact } from './nrj8n-f11-billing-evidence';
import {
	NativeStripeMeterGateway,
	StripeProviderBindingSchema,
} from './nrj8n-stripe-meter-gateway';

const Ref = z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/),
	Secret = z.string().regex(/^NRJ8N_F20_SECRET_[A-Z0-9_]{1,100}$/);
const Source = z.enum(['execution-engine', 'r38-ai', 'connector', 'storage']);
const Unit = z.enum(['exec', 'tokens', 'api_call', 'bytes']);
const Plan = z
	.object({
		tenantId: Ref,
		subscriptionId: z.string().regex(/^sub_[A-Za-z0-9_]{1,124}$/),
		customerId: z.string().regex(/^cus_[A-Za-z0-9_]{1,124}$/),
		accountKey: Ref,
		livemode: z.boolean(),
		priceId: z.string().regex(/^price_[A-Za-z0-9_]{1,124}$/),
		meterEventName: Ref.max(100),
		unitKind: Unit,
		unitPriceMinor: z.number().int().min(0).max(100000000),
		currency: z.string().regex(/^[a-z]{3}$/),
		pricingVersion: Ref,
		source: Source,
		startsAtSeconds: z.number().int().positive(),
		endsAtSeconds: z.number().int().positive(),
	})
	.strict();
const Endpoint = z
	.object({
		endpointId: Ref,
		accountKey: Ref,
		livemode: z.boolean(),
		connectedAccountId: z
			.string()
			.regex(/^acct_[A-Za-z0-9_]{1,120}$/)
			.nullable(),
		apiVersion: z.string().regex(/^20[0-9]{2}-[0-9]{2}-[0-9]{2}\.[a-z]+$/),
		secretEnvs: z.array(Secret).min(1).max(8),
	})
	.strict();
const Tenant = z
	.object({
		tenantId: Ref,
		meterActors: z.array(Ref).min(1).max(200),
		portalActors: z.array(Ref).max(200).default([]),
		workerActorId: Ref.optional(),
		autoMeterEnabled: z.boolean().default(false),
	})
	.strict();
const map: Record<z.infer<typeof Source>, z.infer<typeof Unit>> = {
	'execution-engine': 'exec',
	'r38-ai': 'tokens',
	connector: 'api_call',
	storage: 'bytes',
};
const Config = z
	.object({
		schemaVersion: z.literal(1),
		providers: z.array(StripeProviderBindingSchema).min(1).max(40),
		endpoints: z.array(Endpoint).min(1).max(40),
		tenants: z.array(Tenant).min(1).max(100),
		plans: z.array(Plan).min(1).max(500),
		signers: z.array(F11SignerSchema).min(1).max(500),
	})
	.strict()
	.superRefine((c, ctx) => {
		const unique = (a: string[]) => new Set(a).size === a.length,
			issue = () => ctx.addIssue({ code: 'custom', message: 'Ambiguous billing configuration.' });
		if (
			!unique(c.providers.map((p) => p.accountKey + ':' + p.livemode)) ||
			!unique(c.endpoints.map((p) => p.endpointId)) ||
			!unique(c.tenants.map((t) => t.tenantId)) ||
			!unique(c.signers.map((s) => JSON.stringify([s.tenantId, s.source, s.keyId])))
		)
			issue();
		for (const e of c.endpoints)
			if (
				!unique(e.secretEnvs) ||
				!c.providers.some(
					(p) =>
						p.accountKey === e.accountKey &&
						p.livemode === e.livemode &&
						p.connectedAccountId === e.connectedAccountId &&
						p.apiVersion === e.apiVersion,
				)
			)
				issue();
		for (const t of c.tenants)
			if (
				!unique(t.meterActors) ||
				!unique(t.portalActors) ||
				(t.autoMeterEnabled && (!t.workerActorId || !t.meterActors.includes(t.workerActorId)))
			)
				issue();
		for (const p of c.plans) {
			if (
				p.startsAtSeconds >= p.endsAtSeconds ||
				map[p.source] !== p.unitKind ||
				!c.tenants.some((t) => t.tenantId === p.tenantId) ||
				!c.providers.some((b) => b.accountKey === p.accountKey && b.livemode === p.livemode)
			)
				issue();
			if (
				c.plans.some(
					(other) =>
						other !== p &&
						other.tenantId === p.tenantId &&
						other.source === p.source &&
						other.startsAtSeconds < p.endsAtSeconds &&
						p.startsAtSeconds < other.endsAtSeconds,
				)
			)
				issue();
			if (
				c.plans.some(
					(other) =>
						other !== p &&
						other.subscriptionId === p.subscriptionId &&
						other.accountKey === p.accountKey &&
						other.livemode === p.livemode &&
						(other.tenantId !== p.tenantId ||
							other.customerId !== p.customerId ||
							other.currency !== p.currency),
				)
			)
				issue();
			// Stripe's customer portal exposes the customer's subscriptions. A customer may NEVER span SaaS tenants.
			if (
				c.plans.some(
					(other) =>
						other !== p &&
						other.accountKey === p.accountKey &&
						other.livemode === p.livemode &&
						other.customerId === p.customerId &&
						other.tenantId !== p.tenantId,
				)
			)
				issue();
		}
	});
type Principal = { tenantId: string; actorId: string };
type PlanBinding = z.infer<typeof Plan>;
const unavailable = () =>
	new StripeBillingError('Native billing configuration unavailable.', 503, 'BILLING_UNAVAILABLE');
const denied = () =>
	new StripeBillingError('Billing resource access denied.', 403, 'BILLING_ACCESS_DENIED');
const price = (p: PlanBinding): StripePriceBinding => ({
	tenantId: p.tenantId,
	subscriptionId: p.subscriptionId,
	customerId: p.customerId,
	accountKey: p.accountKey,
	livemode: p.livemode,
	priceId: p.priceId,
	meterEventName: p.meterEventName,
	unitKind: p.unitKind,
	unitPriceMinor: p.unitPriceMinor,
	currency: p.currency,
	pricingVersion: p.pricingVersion,
});
@Service()
export class Nrj8nStripeBillingHost {
	private timer: ReturnType<typeof setTimeout> | undefined;
	private stopped = true;
	private offset = 0;
	private lastWarning = 0;
	private readonly cursors = new Map<string, string>();
	private readonly planOffsets = new Map<string, number>();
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
			return Config.parse(JSON.parse(process.env.NRJ8N_F20_BILLING_AUTHORITY ?? ''));
		} catch {
			throw unavailable();
		}
	}
	private async member(p: Principal, write: boolean, manager: EntityManager) {
		const user = await manager.findOne(Person, {
			where: { id: p.actorId, disabled: false },
			relations: { role: true, authIdentities: true },
		});
		if (
			!user ||
			user.isPending ||
			!(await manager.existsBy(ProjectRelation, { projectId: p.tenantId, userId: p.actorId }))
		)
			return false;
		return await userHasScopes(
			user,
			[write ? 'project:manageMembers' : 'project:read'],
			false,
			{ projectId: p.tenantId },
			manager,
		);
	}
	async authorizeUser(p: Principal) {
		return this.ready && (await this.member(p, false, this.source.manager));
	}
	context(tenant?: string, scheduled = false) {
		if (!this.ready) throw unavailable();
		const raw = process.env.NRJ8N_F20_BILLING_AUTHORITY,
			c = this.bindings(),
			source = this.source;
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
		const manager = () => (tx?.isTransactionActive ? tx.manager : source.manager),
			unchanged = () =>
				raw === process.env.NRJ8N_F20_BILLING_AUTHORITY &&
				(!scheduled || (!this.stopped && this.instance.isLeader)),
			scope = (p: Principal) => tenant === p.tenantId && unchanged();
		const authority: StripeBillingAuthority = {
			authorize: async (p, subscriptionId, action) => {
				const t = c.tenants.find((t) => t.tenantId === p.tenantId);
				if (
					!scope(p) ||
					!t ||
					!c.plans.some((x) => x.tenantId === p.tenantId && x.subscriptionId === subscriptionId)
				)
					return false;
				if (
					(action === 'meter' && !t.meterActors.includes(p.actorId)) ||
					(action === 'dispatch' && t.workerActorId !== p.actorId)
				)
					return false;
				return await this.member(p, action !== 'read', manager());
			},
			usage: async (p, usageSource, eventId) => {
				if (
					!scope(p) ||
					!(await this.member(p, true, manager())) ||
					!c.tenants.some((t) => t.tenantId === p.tenantId && t.meterActors.includes(p.actorId))
				)
					throw denied();
				return await readF11BillingFact(db, p.tenantId, usageSource, eventId, c.signers, (fact) => {
					const matches = c.plans.filter(
						(x) =>
							x.tenantId === p.tenantId &&
							x.source === fact.source &&
							x.unitKind === fact.unitKind &&
							x.startsAtSeconds <= fact.occurredAtSeconds &&
							fact.occurredAtSeconds < x.endsAtSeconds,
					);
					if (matches.length !== 1) throw denied();
					return matches[0].subscriptionId;
				});
			},
			price: async (p, subscriptionId, unitKind, when) => {
				if (!scope(p) || !(await this.member(p, true, manager()))) throw denied();
				const matches = c.plans.filter(
					(x) =>
						x.tenantId === p.tenantId &&
						x.subscriptionId === subscriptionId &&
						x.unitKind === unitKind &&
						x.startsAtSeconds <= when &&
						when < x.endsAtSeconds,
				);
				if (matches.length !== 1) throw denied();
				return price(matches[0]);
			},
			endpoint: async (endpointId) => {
				if (tenant !== undefined || !unchanged()) return null;
				const e = c.endpoints.find((x) => x.endpointId === endpointId);
				if (!e) return null;
				const secrets = e.secretEnvs.map((k) => process.env[k]);
				if (secrets.some((s) => !s || !/^whsec_[A-Za-z0-9_]{12,512}$/.test(s))) return null;
				return {
					endpointId: e.endpointId,
					accountKey: e.accountKey,
					livemode: e.livemode,
					connectedAccountId: e.connectedAccountId,
					apiVersion: e.apiVersion,
					secrets: secrets as string[],
				};
			},
			subscription: async (accountKey, livemode, customerId, subscriptionId) => {
				if (tenant !== undefined || !unchanged()) throw denied();
				const p = c.plans.find(
					(x) =>
						x.accountKey === accountKey &&
						x.livemode === livemode &&
						x.customerId === customerId &&
						x.subscriptionId === subscriptionId,
				);
				if (!p) throw denied();
				return price(p);
			},
		};
		const gateway = new NativeStripeMeterGateway(db, c.providers),
			service = new StripeBillingService(db, coordinator, authority, gateway);
		return {
			service,
			rate: new PostgresTenantRateLimiter(db, { capacity: 30, refillPerSecond: 1 }),
			plans: async (p: Principal) => {
				if (!scope(p) || !(await this.member(p, false, manager()))) throw denied();
				const actor = c.tenants.find((t) => t.tenantId === p.tenantId),
					now = Math.floor(Date.now() / 1000);
				return c.plans
					.filter(
						(x) => x.tenantId === p.tenantId && x.startsAtSeconds <= now && now < x.endsAtSeconds,
					)
					.map((x) => ({
						subscriptionId: x.subscriptionId,
						accountKey: x.accountKey,
						livemode: x.livemode,
						source: x.source,
						unitKind: x.unitKind,
						unitPriceMinor: x.unitPriceMinor,
						currency: x.currency,
						pricingVersion: x.pricingVersion,
						portalAvailable:
							!!actor?.portalActors.includes(p.actorId) &&
							c.providers.some(
								(b) => b.accountKey === x.accountKey && b.livemode === x.livemode && !!b.portal,
							),
					}));
			},
			meter: async (p: Principal, id: string) => {
				const record = await service.getById(p, id);
				if (!record) return null;
				const submission = await gateway.submissionState({
					identifier: record.id,
					accountKey: record.price.accountKey,
					livemode: record.price.livemode,
				});
				return { ...record, submissionState: submission.state };
			},
			enqueueMeasured: async (p: Principal) => {
				const t = c.tenants.find((t) => t.tenantId === p.tenantId);
				if (
					!scope(p) ||
					!t?.autoMeterEnabled ||
					t.workerActorId !== p.actorId ||
					!t.meterActors.includes(p.actorId) ||
					!(await this.member(p, true, manager()))
				)
					throw denied();
				const name = (n: string) => {
					const full = this.config.tablePrefix + n;
					if (full.includes('\0') || Buffer.byteLength(full) > 63) throw unavailable();
					return '"' + full.replace(/"/g, '""') + '"';
				};
				const events = name('nrj8n_telemetry_metering_f11'),
					meters = name('nrj8n_stripe_billing_metering_f20'),
					now = Math.floor(Date.now() / 1000);
				let queued = 0,
					held = 0,
					checked = 0;
				// Bounded, rotating source scan. Only canonical facts with an approved
				// effective plan can reach the service's signature re-verification.
				const eligible = c.plans.filter(
					(x) =>
						x.tenantId === p.tenantId &&
						x.startsAtSeconds <= now &&
						x.endsAtSeconds > now - 34 * 86400,
				);
				const count = Math.min(4, eligible.length),
					start = this.planOffsets.get(p.tenantId) ?? 0;
				if (eligible.length) this.planOffsets.set(p.tenantId, (start + count) % eligible.length);
				for (let n = 0; n < count; n++) {
					const plan = eligible[(start + n) % eligible.length];
					if (checked >= 20) break;
					const cursorKey = [
							p.tenantId,
							plan.source,
							plan.pricingVersion,
							plan.startsAtSeconds,
						].join('|'),
						cursor = this.cursors.get(cursorKey) ?? '';
					const rows = (
						await db.query<{ source: string; event_id: string }>(
							`SELECT e.source,e.event_id FROM ${events} e
						WHERE e.tenant_id=$1 AND e.source=$2 AND e.event_id>$3 AND e.payload_json->>'billable'='true'
						AND (CASE WHEN jsonb_typeof(e.payload_json->'endedAtMs')='number' THEN (e.payload_json->>'endedAtMs')::numeric ELSE NULL END)>=$4
						AND (CASE WHEN jsonb_typeof(e.payload_json->'endedAtMs')='number' THEN (e.payload_json->>'endedAtMs')::numeric ELSE NULL END)<$5
						AND NOT EXISTS(SELECT 1 FROM ${meters} m WHERE m.tenant_id=e.tenant_id AND m.usage_source=e.source AND m.usage_event_id=e.event_id)
						ORDER BY e.event_id LIMIT $6`,
							[
								p.tenantId,
								plan.source,
								cursor,
								Math.max(plan.startsAtSeconds, now - 34 * 86400) * 1000,
								Math.min(plan.endsAtSeconds, now + 1) * 1000,
								20 - checked,
							],
						)
					).rows;
					if (!rows.length) {
						this.cursors.delete(cursorKey);
						continue;
					}
					for (const row of rows) {
						checked++;
						this.cursors.set(cursorKey, row.event_id);
						try {
							const id =
								'auto-' +
								createHash('sha256')
									.update(JSON.stringify([p.tenantId, row.source, row.event_id]))
									.digest('hex');
							const result = await service.create(p, id, {
								subscriptionId: plan.subscriptionId,
								usageSource: row.source,
								usageEventId: row.event_id,
							});
							if (!result.result.eventDeduplicated) queued++;
						} catch {
							held++;
						}
					}
				}
				if (this.cursors.size > 1000) this.cursors.clear();
				return { checked, queued, held };
			},

			portal: async (
				p: Principal,
				subscriptionId: string,
				accountKey: string,
				livemode: boolean,
				key: string,
			) => {
				if (
					!scope(p) ||
					!(await this.member(p, true, manager())) ||
					!c.tenants.some((t) => t.tenantId === p.tenantId && t.portalActors.includes(p.actorId))
				)
					throw denied();
				const matches = c.plans.filter(
					(x) =>
						x.tenantId === p.tenantId &&
						x.subscriptionId === subscriptionId &&
						x.accountKey === accountKey &&
						x.livemode === livemode,
				);
				if (!matches.length) throw denied();
				// Immutable tenant/customer binding is validated globally above.
				const idempotency =
					'nrj8n-portal-' +
					createHash('sha256')
						.update(
							JSON.stringify([p.tenantId, p.actorId, subscriptionId, accountKey, livemode, key]),
						)
						.digest('hex');
				const result = await gateway.openPortal(price(matches[0]), idempotency);
				if (!scope(p) || !(await this.member(p, true, manager()))) throw denied();
				return result;
			},
		};
	}
	start() {
		if (!this.ready || !process.env.NRJ8N_F20_BILLING_AUTHORITY || !this.stopped) return;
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
			const c = this.bindings(),
				tenants = c.tenants.filter((t) => t.workerActorId);
			if (!tenants.length) return;
			const t = tenants[this.offset++ % tenants.length];
			if (!t.workerActorId) return;
			const p = { tenantId: t.tenantId, actorId: t.workerActorId },
				ctx = this.context(t.tenantId, true);
			if (t.autoMeterEnabled) {
				try {
					await ctx.enqueueMeasured(p);
				} catch {
					if (Date.now() - this.lastWarning > 60000) {
						this.lastWarning = Date.now();
						this.logger.warn(
							'NRJ8N F11 usage intake held; verify canonical evidence and price bindings.',
						);
					}
				}
			}
			if (
				c.plans.some(
					(plan) =>
						plan.tenantId === t.tenantId &&
						c.providers.some(
							(provider) =>
								provider.accountKey === plan.accountKey &&
								provider.livemode === plan.livemode &&
								provider.dispatchEnabled,
						),
				)
			)
				await ctx.service.dispatch(p);
		} catch {
			const now = Date.now();
			if (now - this.lastWarning > 60000) {
				this.lastWarning = now;
				this.logger.warn('NRJ8N Stripe dispatch held; inspect immutable submission evidence.');
			}
		} finally {
			this.schedule(5000);
		}
	}
}
