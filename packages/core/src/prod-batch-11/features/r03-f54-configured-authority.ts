import { createHash, createHmac, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import type { SqlQueryExecutor } from '../../prod-batch-1/db/postgres-repository';
import {
	CardPlanSchema,
	CreateHitlApprovalCardSchema,
	UpdateHitlApprovalCardSchema,
	HitlApprovalCardError,
	type HitlCardAuthority,
	type CardDecisionReceipt,
	type CardDeliveryAuthority,
	type CardDeliveryLookup,
	type CardDeliveryProof,
	type CreateHitlApprovalCardInput,
} from './r03-f54-hitl-approval-cards';
import {
	HITL_CHANNELS,
	HITL_PREVIEW_KINDS,
	type CardBinding,
	type CardAction,
} from './r03-f54-card-protocol';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/),
	Sig = z.string().regex(/^[a-f0-9]{128}$/);
const Principal = z.object({ tenantId: Ref, actorId: Ref }).strict();
type Principal = z.infer<typeof Principal>;
const Url = z
	.string()
	.max(1024)
	.refine((v) => {
		try {
			const u = new URL(v);
			return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
		} catch {
			return false;
		}
	});
const Pin = z
	.object({ keyId: Digest, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Service = z.object({ base: Url, keys: z.array(Pin).min(1).max(20) }).strict();
const Binding = CreateHitlApprovalCardSchema.extend({
	tenantId: Ref,
	workflowId: Ref,
	destinationRef: Ref,
	providerActorRef: Ref,
	previewKind: z.enum(HITL_PREVIEW_KINDS),
	issuerActorIds: z.array(Ref).min(1).max(200),
	workerActorIds: z.array(Ref).min(1).max(200),
	policyTokenEnv: Env,
	deliveryTokenEnv: Env,
}).strict();
export const HitlCardCallbackSchema = z
	.object({
		body: z
			.object({
				principal: Principal,
				approvalId: Ref,
				channel: z.enum(HITL_CHANNELS),
				providerActorRef: Ref,
				eventId: Ref,
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: z.number().int().positive(),
			})
			.strict(),
		signature: Sig,
		input: UpdateHitlApprovalCardSchema,
	})
	.strict();
const Config = z
	.object({
		policy: Service,
		delivery: Service,
		callbackKeys: z
			.array(Pin.extend({ tenantId: Ref, channel: z.enum(HITL_CHANNELS) }).strict())
			.max(100),
		tenants: z
			.array(
				z
					.object({
						tenantId: Ref,
						activeKeyId: Ref,
						keys: z
							.array(z.object({ keyId: Ref, secretEnv: Env }).strict())
							.min(1)
							.max(20),
					})
					.strict(),
			)
			.min(1)
			.max(200),
		bindings: z.array(Binding).min(1).max(1000),
	})
	.strict();
const Wire = z
	.object({
		body: z
			.object({
				principal: Principal,
				purpose: Ref,
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const SignedPlan = CardPlanSchema.extend({ workflowId: Ref, approvalChecksum: Digest }).strict();
const Receipt = z
	.object({
		cardId: z.string().uuid(),
		deliveryKey: Ref,
		channel: z.enum(HITL_CHANNELS),
		destinationRef: Ref,
		providerMessageRef: Ref,
		sentAtMs: z.number().int().nonnegative(),
	})
	.strict();
const DeliveryLookup = z.discriminatedUnion('state', [
	z.object({ state: z.literal('absent') }).strict(),
	z.object({ state: z.literal('unknown') }).strict(),
	z.object({ state: z.literal('found'), receipt: Receipt }).strict(),
]);
const Decision = z.object({ idempotent: z.literal(true) }).strict();
type Binding = z.infer<typeof Binding>;
type Callback = z.input<typeof HitlCardCallbackSchema>;
export type CardAccess = 'issue' | 'deliver' | 'decide';
export type CanonicalApprovalSnapshot = {
	approvalId: string;
	tenantId: string;
	workflowId: string;
	nodeId: string;
	creatorId: string;
	version: number;
	status: string;
	expiresAtMs: number;
	auditChecksum: string;
	recipientAssigned: boolean;
	recipientHasVoted: boolean;
};
export interface CanonicalCardPort {
	read(
		db: SqlQueryExecutor,
		tenantId: string,
		approvalId: string,
		recipientActorId: string,
	): Promise<CanonicalApprovalSnapshot | null>;
	commit(
		db: SqlQueryExecutor,
		p: Principal,
		b: CardBinding,
		action: CardAction,
		editSummary: string | null,
	): Promise<CardDecisionReceipt>;
}
const digest = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const denied = () =>
	new HitlApprovalCardError(
		403,
		'HITL_ACCESS_DENIED',
		'Signed card scope, assignment or provider identity denied.',
	);
const unavailable = () =>
	new HitlApprovalCardError(
		503,
		'HITL_AUTHORITY_UNAVAILABLE',
		'Canonical F03 or R22/channel provider unavailable.',
	);
const keyId = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex');
async function bounded(response: Response): Promise<unknown> {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			size += item.value.length;
			if (size > 1024 * 1024) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(item.value);
		}
		return JSON.parse(
			new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
		) as unknown;
	} finally {
		reader.releaseLock();
	}
}
/** Native R22 plan and channel gateway are independently signed; canonical F03
 * transaction is injected from the integrated F03 branch, never emulated. */
export class ConfiguredHitlCardAuthority implements HitlCardAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<string, KeyObject>();
	private readonly decisionProofs = new Map<
		string,
		{ checksum: string; version: number; expiresAtMs: number }
	>();
	readonly delivery: CardDeliveryAuthority;
	constructor(
		raw: string,
		private readonly db: SqlQueryExecutor,
		private readonly canonical: CanonicalCardPort,
		private readonly secret: (name: string) => string | undefined,
		private readonly nativeAccess: (
			p: Principal,
			b: Binding,
			phase: CardAccess,
			db?: SqlQueryExecutor,
		) => Promise<boolean>,
		private readonly workflowId?: string,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 2 * 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const { policy, delivery, callbackKeys, tenants, bindings } = this.config;
		for (const record of [...policy.keys, ...delivery.keys, ...callbackKeys]) {
			if (this.keys.has(record.keyId) || !record.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
				throw unavailable();
			const key = createPublicKey(record.pem);
			if (key.asymmetricKeyType !== 'ed25519' || keyId(key) !== record.keyId) throw unavailable();
			this.keys.set(record.keyId, key);
		}
		if (
			new Set(tenants.map((t) => t.tenantId)).size !== tenants.length ||
			tenants.some(
				(t) =>
					!t.keys.some((k) => k.keyId === t.activeKeyId) ||
					new Set(t.keys.map((k) => k.keyId)).size !== t.keys.length,
			) ||
			new Set(
				bindings.map((b) => digest([b.tenantId, b.approvalId, b.recipientActorId, b.channel])),
			).size !== bindings.length ||
			bindings.some(
				(b) =>
					!tenants.some((t) => t.tenantId === b.tenantId) ||
					b.policyTokenEnv === b.deliveryTokenEnv,
			)
		)
			throw unavailable();
		this.delivery = {
			lookup: async (p, b, key) => await this.lookupDelivery(p, b, key),
			send: async (p, b, value) => await this.sendDelivery(p, b, value),
		};
	}
	private binding(p: Principal, request: CreateHitlApprovalCardInput) {
		return this.config.bindings.find(
			(b) =>
				b.tenantId === p.tenantId &&
				b.approvalId === request.approvalId &&
				b.recipientActorId === request.recipientActorId &&
				b.channel === request.channel &&
				(this.workflowId === undefined || b.workflowId === this.workflowId),
		);
	}
	private async access(p: Principal, b: Binding, phase: CardAccess, db?: SqlQueryExecutor) {
		const allowed =
			phase === 'decide'
				? p.actorId === b.recipientActorId
				: phase === 'issue'
					? b.issuerActorIds.includes(p.actorId)
					: b.workerActorIds.includes(p.actorId);
		return allowed && (await this.nativeAccess(p, b, phase, db));
	}
	private async request(
		service: 'policy' | 'delivery',
		p: Principal,
		b: Binding,
		purpose: string,
		request: unknown,
	) {
		const config = this.config[service],
			secret = this.secret(service === 'policy' ? b.policyTokenEnv : b.deliveryTokenEnv);
		if (!secret || !/^[!-~]{32,8192}$/.test(secret)) throw unavailable();
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), purpose === 'delivery/send' ? 15000 : 5000);
		try {
			const response = await this.transport(config.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + secret },
				redirect: 'error',
				signal: ctrl.signal,
				body: JSON.stringify({ principal: p, request }),
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const wire = Wire.parse(await bounded(response)),
				body = wire.body,
				key = config.keys.some((k) => k.keyId === body.keyId && k.expiresAtMs > Date.now())
					? this.keys.get(body.keyId)
					: undefined;
			if (
				!Object.hasOwn(body, 'result') ||
				!key ||
				digest(body.principal) !== digest(p) ||
				body.purpose !== purpose ||
				body.requestDigest !== digest(request) ||
				body.expiresAtMs <= Date.now() ||
				body.expiresAtMs > Date.now() + 60000 ||
				!verify(
					null,
					Buffer.from(
						canonicalNrj8nJson([
							service === 'policy' ? 'nrj8n-r22-card-v1' : 'nrj8n-f54-delivery-v1',
							body,
						]),
					),
					key,
					Buffer.from(wire.signature, 'hex'),
				)
			)
				throw denied();
			return { body: { ...body, result: body.result }, signature: wire.signature };
		} catch (e) {
			if (e instanceof HitlApprovalCardError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async resolvePlan(p: Principal, request: CreateHitlApprovalCardInput, phase: CardAccess) {
		const b = this.binding(p, request);
		if (!b || !(await this.access(p, b, phase))) return null;
		const snapshot = await this.canonical.read(
			this.db,
			p.tenantId,
			b.approvalId,
			b.recipientActorId,
		);
		if (
			!snapshot ||
			snapshot.workflowId !== b.workflowId ||
			snapshot.tenantId !== p.tenantId ||
			!snapshot.recipientAssigned ||
			snapshot.recipientHasVoted ||
			!['pending', 'escalated'].includes(snapshot.status) ||
			snapshot.expiresAtMs <= Date.now()
		)
			return null;
		const wire = await this.request('policy', p, b, 'card/plan', {
			phase,
			workflowId: b.workflowId,
			approvalId: b.approvalId,
			recipientActorId: b.recipientActorId,
			channel: b.channel,
			approvalVersion: snapshot.version,
			approvalChecksum: snapshot.auditChecksum,
			destinationRef: b.destinationRef,
			previewKind: b.previewKind,
		});
		const signed = SignedPlan.safeParse(wire.body.result);
		if (!signed.success) throw denied();
		const { workflowId, approvalChecksum, ...plan } = signed.data;
		if (
			workflowId !== b.workflowId ||
			approvalChecksum !== snapshot.auditChecksum ||
			plan.tenantId !== p.tenantId ||
			plan.approvalId !== b.approvalId ||
			plan.approvalVersion !== snapshot.version ||
			plan.recipientActorId !== b.recipientActorId ||
			plan.channel !== b.channel ||
			plan.destinationRef !== b.destinationRef ||
			plan.previewKind !== b.previewKind ||
			plan.expiresAtMs > snapshot.expiresAtMs
		)
			throw denied();
		if (phase === 'decide')
			this.decisionProofs.set(
				digest([
					p.tenantId,
					request.approvalId,
					request.recipientActorId,
					request.channel,
					plan.approvalVersion,
					plan.previewDigest,
				]),
				{
					checksum: approvalChecksum,
					version: snapshot.version,
					expiresAtMs: wire.body.expiresAtMs,
				},
			);
		return plan;
	}
	async listWebApprovals(p: Principal) {
		const candidates = this.config.bindings.filter(
			(b) =>
				b.tenantId === p.tenantId &&
				b.workflowId === this.workflowId &&
				b.channel === 'web' &&
				b.recipientActorId === p.actorId,
		);
		const result: Array<{ approvalId: string; version: number }> = [];
		for (const b of candidates) {
			if (!(await this.access(p, b, 'decide'))) continue;
			const snapshot = await this.canonical.read(this.db, p.tenantId, b.approvalId, p.actorId);
			if (
				snapshot &&
				snapshot.tenantId === p.tenantId &&
				snapshot.workflowId === b.workflowId &&
				snapshot.recipientAssigned &&
				!snapshot.recipientHasVoted &&
				['pending', 'escalated'].includes(snapshot.status) &&
				snapshot.expiresAtMs > Date.now()
			)
				result.push({ approvalId: b.approvalId, version: snapshot.version });
		}
		return result;
	}
	async authorizeScheduler(p: Principal) {
		const bindings = this.config.bindings.filter((b) => b.tenantId === p.tenantId);
		if (!bindings.length) return false;
		for (const b of bindings) if (!(await this.access(p, b, 'deliver'))) return false;
		return true;
	}
	async activeKey(p: Principal) {
		const keyId = this.config.tenants.find((t) => t.tenantId === p.tenantId)?.activeKeyId;
		return keyId ? await this.resolveKey(p, keyId) : null;
	}
	async resolveKey(p: Principal, keyId: string) {
		const key = this.config.tenants
				.find((t) => t.tenantId === p.tenantId)
				?.keys.find((k) => k.keyId === keyId),
			secret = key ? this.secret(key.secretEnv) : undefined;
		if (!secret || !/^[a-f0-9]{64}$/.test(secret)) return null;
		const master = Buffer.from(secret, 'hex');
		try {
			return {
				keyId,
				secret: createHmac('sha256', master)
					.update(canonicalNrj8nJson(['nrj8n-f54-tenant-key-v1', p.tenantId, keyId]))
					.digest(),
			};
		} finally {
			master.fill(0);
		}
	}
	async commitDecision(
		db: SqlQueryExecutor,
		p: Principal,
		card: CardBinding,
		action: CardAction,
		editSummary: string | null,
	) {
		const b = this.binding(p, card),
			proof = this.decisionProofs.get(
				digest([
					p.tenantId,
					card.approvalId,
					card.recipientActorId,
					card.channel,
					card.approvalVersion,
					card.previewDigest,
				]),
			);
		if (!b || !proof || proof.expiresAtMs <= Date.now() || !(await this.access(p, b, 'decide', db)))
			throw denied();
		const snapshot = await this.canonical.read(
			db,
			p.tenantId,
			card.approvalId,
			card.recipientActorId,
		);
		if (
			!snapshot ||
			snapshot.version !== proof.version ||
			snapshot.auditChecksum !== proof.checksum ||
			snapshot.workflowId !== b.workflowId ||
			!snapshot.recipientAssigned ||
			snapshot.recipientHasVoted
		)
			throw denied();
		return await this.canonical.commit(db, p, card, action, editSummary);
	}
	authenticateCallback(raw: Callback) {
		const providerCallback = HitlCardCallbackSchema.parse(raw),
			body = providerCallback.body,
			request = {
				approvalId: body.approvalId,
				recipientActorId: body.principal.actorId,
				channel: body.channel,
			},
			b = this.binding(body.principal, request);
		const key = this.config.callbackKeys.some(
			(k) =>
				k.keyId === body.keyId &&
				k.tenantId === body.principal.tenantId &&
				k.channel === body.channel &&
				k.expiresAtMs > Date.now(),
		)
			? this.keys.get(body.keyId)
			: undefined;
		if (
			!b ||
			body.channel === 'web' ||
			b.providerActorRef !== body.providerActorRef ||
			!key ||
			body.requestDigest !== digest(providerCallback.input) ||
			body.expiresAtMs <= Date.now() ||
			body.expiresAtMs > Date.now() + 60000 ||
			!verify(
				null,
				Buffer.from(canonicalNrj8nJson(['nrj8n-f54-provider-callback-v1', body])),
				key,
				Buffer.from(providerCallback.signature, 'hex'),
			)
		)
			throw denied();
		return {
			principal: body.principal,
			approvalId: body.approvalId,
			channel: body.channel,
			input: providerCallback.input,
			idempotencyKey: digest([
				'f54-callback',
				body.principal.tenantId,
				body.channel,
				body.eventId,
				providerCallback.input.token.slice(0, 36),
			]),
		};
	}
	private async deliveryBinding(p: Principal, card: CardBinding) {
		const b = this.binding(p, card);
		if (!b || card.destinationRef !== b.destinationRef || !(await this.access(p, b, 'deliver')))
			throw denied();
		return b;
	}
	private async lookupDelivery(
		p: Principal,
		card: CardBinding,
		key: string,
	): Promise<CardDeliveryLookup> {
		const b = await this.deliveryBinding(p, card),
			wire = await this.request('delivery', p, b, 'delivery/lookup', {
				deliveryKey: key,
				cardId: card.id,
				channel: card.channel,
				destinationRef: card.destinationRef,
			});
		const value = DeliveryLookup.parse(wire.body.result);
		return value.state === 'found'
			? {
					state: 'found' as const,
					proof: { receipt: value.receipt, body: wire.body, signature: wire.signature },
				}
			: { state: value.state };
	}
	private async sendDelivery(
		p: Principal,
		card: CardBinding,
		delivery: { deliveryKey: string; destinationRef: string; rendered: unknown },
	): Promise<CardDeliveryProof> {
		const b = await this.deliveryBinding(p, card);
		const scope = {
			deliveryKey: delivery.deliveryKey,
			cardId: card.id,
			channel: card.channel,
			destinationRef: card.destinationRef,
		};
		if (
			delivery.destinationRef !== scope.destinationRef ||
			scope.deliveryKey !== 'f54-delivery:' + card.id
		)
			throw denied();
		const capability = await this.request('delivery', p, b, 'delivery/idempotency', scope);
		if (!Decision.safeParse(capability.body.result).success) throw unavailable();
		const wire = await this.request('delivery', p, b, 'delivery/send', {
				...scope,
				rendered: delivery.rendered,
			}),
			receipt = Receipt.parse(wire.body.result);
		return { receipt, body: wire.body, signature: wire.signature };
	}
}
