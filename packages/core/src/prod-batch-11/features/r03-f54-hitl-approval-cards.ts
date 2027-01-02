import { createHash, createHmac, randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	HITL_CHANNELS,
	HITL_PREVIEW_KINDS,
	previewDigest,
	renderApprovalCard,
	signApprovalCard,
	verifyApprovalCard,
	type CardBinding,
	type CardChannel,
	type CardAction,
} from './r03-f54-card-protocol';

export const HITL_APPROVAL_EVENT_TYPE =
	'com.kestrel.r03.multi_channel_interactive_hitl_approval_cards.v1';
export { HITL_CHANNELS, HITL_PREVIEW_KINDS };
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Id = z.string().uuid();
const Time = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
export const CreateHitlApprovalCardSchema = z
	.object({
		approvalId: Ref,
		recipientActorId: Ref,
		channel: z.enum(HITL_CHANNELS),
	})
	.strict();
export const UpdateHitlApprovalCardSchema = z
	.object({
		token: z.string().regex(/^[a-f0-9-]{36}\.[a-f0-9]{64}$/),
		action: z.enum(['approve', 'reject', 'edit']),
		editSummary: z.string().trim().min(4).max(1000).optional(),
	})
	.strict()
	.refine(
		(x) => (x.action === 'edit') === (x.editSummary !== undefined),
		'Edit requires a request; approve/reject cannot mutate preview.',
	);
export const CardPlanSchema = CreateHitlApprovalCardSchema.extend({
	tenantId: Ref,
	approvalVersion: z.number().int().positive(),
	previewKind: z.enum(HITL_PREVIEW_KINDS),
	preview: z.string().min(4).max(8000),
	previewDigest: Hex,
	destinationRef: Ref,
	notBeforeMs: Time,
	expiresAtMs: Time,
}).strict();
export type CardPlan = z.infer<typeof CardPlanSchema>;
export type CreateHitlApprovalCardInput = z.infer<typeof CreateHitlApprovalCardSchema>;
export type UpdateHitlApprovalCardInput = z.infer<typeof UpdateHitlApprovalCardSchema>;
type Principal = { tenantId: string; actorId: string };
type Key = { keyId: string; secret: Buffer };
export type CardDecisionReceipt = {
	approvalId: string;
	approvalVersion: number;
	outcome: 'pending' | 'approved' | 'rejected' | 'edit_requested';
	decisionDigest: string;
};
type CardRow = Record<string, unknown> & {
	id: string;
	binding_json: CardBinding;
	status: 'scheduled' | 'queued' | 'consumed';
	decision_json: CardDecisionReceipt | null;
};
export type CardDeliveryReceipt = {
	cardId: string;
	deliveryKey: string;
	channel: CardChannel;
	destinationRef: string;
	providerMessageRef: string;
	sentAtMs: number;
};
export type CardDeliveryProof = {
	receipt: CardDeliveryReceipt;
	body: {
		principal: Principal;
		purpose: string;
		requestDigest: string;
		keyId: string;
		expiresAtMs: number;
		result: unknown;
	};
	signature: string;
};
export type CardDeliveryLookup =
	| { state: 'absent' | 'unknown' }
	| { state: 'found'; proof: CardDeliveryProof };
export interface CardDeliveryAuthority {
	lookup(p: Principal, binding: CardBinding, deliveryKey: string): Promise<CardDeliveryLookup>;
	send(
		p: Principal,
		binding: CardBinding,
		delivery: { deliveryKey: string; destinationRef: string; rendered: unknown },
	): Promise<CardDeliveryProof>;
}
export interface HitlCardAuthority {
	readonly delivery?: CardDeliveryAuthority;
	listWebApprovals?(p: Principal): Promise<Array<{ approvalId: string; version: number }>>;
	/** Authoritative F03 snapshot, R22 identity/role, DLP-safe exact preview,
	 * approved channel destination, primary/backup timing. Never trust roles
	 * or preview supplied by inbound card bodies. */
	resolvePlan(
		p: Principal,
		request: CreateHitlApprovalCardInput,
		phase: 'issue' | 'deliver' | 'decide',
	): Promise<CardPlan | null>;
	authorizeScheduler(p: Principal): Promise<boolean>;
	activeKey(p: Principal): Promise<Key | null>;
	resolveKey(p: Principal, keyId: string): Promise<Key | null>;
	/** DB-only canonical F03 adapter; shares this exact transaction and checks
	 * the current snapshot/actor/role and preview binding before applying a vote.
	 * Edit creates an edit request, never an approval of changed content. */
	commitDecision(
		db: SqlQueryExecutor,
		p: Principal,
		binding: CardBinding,
		action: CardAction,
		editSummary: string | null,
	): Promise<CardDecisionReceipt>;
}
export class HitlApprovalCardError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'HitlApprovalCardError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new HitlApprovalCardError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_hitl_card_grants_f54');
const hash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
async function clock(db: SqlQueryExecutor) {
	const r = await db.query<{ ms: string | number }>(
		'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
	);
	const n = Number(r.rows[0]?.ms);
	if (!Number.isSafeInteger(n)) throw Error('Database clock unavailable.');
	return n;
}
function binding(id: string, plan: CardPlan, keyId: string): CardBinding {
	return {
		id,
		tenantId: plan.tenantId,
		approvalId: plan.approvalId,
		approvalVersion: plan.approvalVersion,
		recipientActorId: plan.recipientActorId,
		channel: plan.channel,
		previewKind: plan.previewKind,
		previewDigest: plan.previewDigest,
		destinationRef: plan.destinationRef,
		notBeforeMs: plan.notBeforeMs,
		expiresAtMs: plan.expiresAtMs,
		keyId,
	};
}
async function loadRow(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		await db.query<CardRow>(
			`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
}
function validatePrincipal(p: Principal) {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
}
function validKey(k: Key | null): k is Key {
	return (
		!!k && Ref.safeParse(k.keyId).success && Buffer.isBuffer(k.secret) && k.secret.length >= 32
	);
}
function requestFrom(b: CardBinding): CreateHitlApprovalCardInput {
	return { approvalId: b.approvalId, recipientActorId: b.recipientActorId, channel: b.channel };
}
export class HitlApprovalCardService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: HitlCardAuthority,
	) {}
	private async plan(
		p: Principal,
		request: CreateHitlApprovalCardInput,
		phase: 'issue' | 'deliver' | 'decide',
		expected?: CardBinding,
	) {
		validatePrincipal(p);
		const candidate = CardPlanSchema.safeParse(await this.authority.resolvePlan(p, request, phase));
		if (!candidate.success) throw fail('HITL_ACCESS_DENIED', 'Approval scope not authorized.', 403);
		const plan = candidate.data;
		if (
			plan.tenantId !== p.tenantId ||
			plan.approvalId !== request.approvalId ||
			plan.recipientActorId !== request.recipientActorId ||
			plan.channel !== request.channel ||
			plan.expiresAtMs <= plan.notBeforeMs ||
			plan.expiresAtMs - plan.notBeforeMs > 604800000 ||
			previewDigest(plan.preview) !== plan.previewDigest ||
			(expected && hash(binding(expected.id, plan, expected.keyId)) !== hash(expected))
		) {
			throw fail('HITL_PLAN_CHANGED', 'Approval snapshot, destination or preview changed.', 403);
		}
		return plan;
	}
	async create(p: Principal, key: string, raw: unknown) {
		const input = CreateHitlApprovalCardSchema.parse(raw),
			plan = await this.plan(p, input, 'issue');
		const signer = await this.authority.activeKey(p);
		if (!validKey(signer))
			throw fail('HITL_SIGNER_UNAVAILABLE', 'Tenant card signer unavailable.', 503);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f54.issue',
				idempotencyKey: key,
				request: { ...input, planDigest: hash(binding('new', plan, signer.keyId)) },
			},
			async (db) => {
				const now = await clock(db);
				if (now >= plan.expiresAtMs || plan.notBeforeMs > now + 604800000)
					throw fail('HITL_EXPIRED', 'Approval card time is invalid.');
				const id = randomUUID(),
					b = binding(id, plan, signer.keyId);
				const inserted = await db.query(
					`INSERT INTO ${table(db)}(id,tenant_id,binding_json,not_before_ms,expires_at_ms,status)
				 VALUES($1,$2,$3::jsonb,$4,$5,'scheduled') ON CONFLICT DO NOTHING RETURNING id`,
					[id, p.tenantId, canonicalNrj8nJson(b), b.notBeforeMs, b.expiresAtMs],
				);
				if (inserted.rowCount !== 1)
					throw fail(
						'HITL_CARD_EXISTS',
						'A card already exists for this approver/channel/snapshot.',
					);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F54',
					entityId: id,
					action: 'issue',
					latencyMs: 0,
				});
				return { id, notBeforeMs: b.notBeforeMs, expiresAtMs: b.expiresAtMs };
			},
		);
	}
	/** Scheduler may enqueue only cards whose actual database deadline elapsed.
	 * External channel delivery is a separate idempotent outbox worker. */
	async queueDueForTenant(p: Principal, limit = 50) {
		validatePrincipal(p);
		if (
			!Number.isInteger(limit) ||
			limit < 1 ||
			limit > 100 ||
			!Object.is(await this.authority.authorizeScheduler(p), true)
		) {
			throw fail('HITL_SCHEDULER_DENIED', 'Scheduler not authorized.', 403);
		}
		const now = await clock(this.db);
		const candidates = await this.db.query<{ id: string }>(
			`SELECT id FROM ${table(this.db)} WHERE tenant_id=$1 AND status='scheduled' AND not_before_ms<=$2 AND expires_at_ms>$2 ORDER BY not_before_ms,id LIMIT $3`,
			[p.tenantId, now, limit],
		);
		const result = { queued: 0, blocked: 0 };
		for (const { id } of candidates.rows) {
			try {
				if ((await this.queueDue(p, id)).queued) result.queued++;
			} catch {
				result.blocked++;
			}
		}
		return result;
	}
	async queueDue(p: Principal, id: string) {
		validatePrincipal(p);
		Id.parse(id);
		const row = await loadRow(this.db, p, id);
		if (!row) throw fail('HITL_CARD_NOT_FOUND', 'Card unavailable.', 404);
		const b = row.binding_json;
		await this.plan(p, requestFrom(b), 'deliver', b);
		if (row.status === 'queued') return { queued: false };
		const result = await this.coordinator.execute(
			{
				...p,
				operation: 'f54.queue',
				idempotencyKey: id,
				request: { id },
			},
			async (db) => {
				const now = await clock(db);
				const moved = await db.query(
					`UPDATE ${table(db)} SET status='queued' WHERE tenant_id=$1 AND id=$2 AND status='scheduled' AND not_before_ms<=$3 AND expires_at_ms>$3 RETURNING id`,
					[p.tenantId, id, now],
				);
				if (moved.rowCount !== 1)
					throw fail('HITL_NOT_DUE', 'Card is not due or no longer active.');
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f54-delivery:' + id,
					topic: HITL_APPROVAL_EVENT_TYPE,
					payload: { cardId: id, channel: b.channel },
				});
				return { queued: true };
			},
		);
		return { queued: !result.deduplicated };
	}
	async prepareDelivery(p: Principal, id: string) {
		Id.parse(id);
		const row = await loadRow(this.db, p, id);
		if (!row || row.status !== 'queued') throw fail('HITL_NOT_QUEUED', 'Card unavailable.');
		const b = row.binding_json,
			plan = await this.plan(p, requestFrom(b), 'deliver', b),
			now = await clock(this.db);
		if (now < b.notBeforeMs || now >= b.expiresAtMs)
			throw fail('HITL_EXPIRED', 'Card is not active.');
		const signer = await this.authority.resolveKey(p, b.keyId);
		if (!validKey(signer) || signer.keyId !== b.keyId)
			throw fail('HITL_SIGNER_UNAVAILABLE', 'Card signer unavailable.', 503);
		const token = signApprovalCard(b, signer.secret);
		return {
			deliveryKey: 'f54-delivery:' + id,
			destinationRef: b.destinationRef,
			rendered: renderApprovalCard(b, plan.preview, token),
		};
	}
	/** List metadata only; never return a token or content before native review. */
	async listWebCards(p: Principal, after?: string) {
		validatePrincipal(p);
		if (after !== undefined) Id.parse(after);
		if (!this.authority.listWebApprovals)
			throw fail('HITL_AUTHORITY_UNAVAILABLE', 'Assigned card inbox unavailable.', 503);
		const approvals = await this.authority.listWebApprovals(p);
		if (!approvals.length) return { items: [], nextCursor: null };
		const rows = (
			await this.db.query<CardRow>(
				`SELECT id,binding_json,status,decision_json FROM ${table(this.db)} WHERE tenant_id=$1 AND binding_json->>'recipientActorId'=$2 AND binding_json->>'channel'='web' AND EXISTS(SELECT 1 FROM jsonb_array_elements($3::jsonb) a WHERE a->>'approvalId'=binding_json->>'approvalId' AND (a->>'version')::int=(binding_json->>'approvalVersion')::int) AND ($4::uuid IS NULL OR id>$4::uuid) AND status='queued' AND not_before_ms<=floor(extract(epoch FROM clock_timestamp())*1000) AND expires_at_ms>floor(extract(epoch FROM clock_timestamp())*1000) ORDER BY id LIMIT 51`,
				[p.tenantId, p.actorId, canonicalNrj8nJson(approvals), after ?? null],
			)
		).rows;
		const items = rows
			.slice(0, 50)
			.map((row) => ({
				cardId: row.id,
				approvalId: row.binding_json.approvalId,
				approvalVersion: row.binding_json.approvalVersion,
				previewKind: row.binding_json.previewKind,
				expiresAtMs: row.binding_json.expiresAtMs,
			}));
		return { items, nextCursor: rows.length > 50 ? (items.at(-1)?.cardId ?? null) : null };
	}
	/** Only the authenticated assigned web recipient may load this card token. */
	async prepareWebReview(p: Principal, id: string) {
		Id.parse(id);
		const row = await loadRow(this.db, p, id);
		if (
			!row ||
			row.status !== 'queued' ||
			row.binding_json.channel !== 'web' ||
			row.binding_json.recipientActorId !== p.actorId
		)
			throw fail('HITL_CARD_NOT_FOUND', 'Card unavailable.', 404);
		const b = row.binding_json,
			plan = await this.plan(p, requestFrom(b), 'decide', b),
			now = await clock(this.db);
		if (now < b.notBeforeMs || now >= b.expiresAtMs)
			throw fail('HITL_EXPIRED', 'Card is not active.', 403);
		const signer = await this.authority.resolveKey(p, b.keyId);
		if (!validKey(signer) || signer.keyId !== b.keyId)
			throw fail('HITL_SIGNER_UNAVAILABLE', 'Card signer unavailable.', 503);
		return {
			cardId: id,
			approvalId: b.approvalId,
			approvalVersion: b.approvalVersion,
			previewKind: b.previewKind,
			expiresAtMs: b.expiresAtMs,
			rendered: renderApprovalCard(b, plan.preview, signApprovalCard(b, signer.secret)),
		};
	}
	/** Dispatch signed provider delivery exactly once. Unknown/lost response must
	 * be recovered by lookup; never resend without a verified idempotent gateway. */
	async dispatchDelivery(p: Principal) {
		validatePrincipal(p);
		const authority = this.authority.delivery;
		if (!authority || !(await this.authority.authorizeScheduler(p)))
			throw fail('HITL_SCHEDULER_DENIED', 'Scoped delivery worker unavailable.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 120, HITL_APPROVAL_EVENT_TYPE);
		if (!claim) return null;
		try {
			const payload = z
					.object({ cardId: Id, channel: z.enum(HITL_CHANNELS) })
					.strict()
					.parse(claim.payload),
				row = await loadRow(this.db, p, payload.cardId);
			if (!row || row.binding_json.channel !== payload.channel)
				throw fail('HITL_CARD_NOT_FOUND', 'Card unavailable.', 404);
			const b = row.binding_json,
				key = 'f54-delivery:' + row.id;
			const lookup = await authority.lookup(p, b, key);
			if (lookup.state === 'unknown')
				throw fail(
					'HITL_DELIVERY_UNKNOWN',
					'Provider delivery outcome unknown; no blind resend.',
					503,
				);
			let proof: CardDeliveryProof;
			if (lookup.state === 'found') proof = lookup.proof;
			else {
				if (row.status !== 'queued' || (await clock(this.db)) >= b.expiresAtMs) {
					await this.coordinator.execute(
						{
							...p,
							operation: 'f54.delivery.suppress',
							idempotencyKey: key,
							request: { cardId: row.id, status: row.status },
						},
						async (db) => {
							if (
								!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId))
							)
								throw fail('HITL_DELIVERY_LEASE_LOST', 'Delivery lease lost.');
							await new PostgresUsageLedgerRepository(db).append({
								tenantId: p.tenantId,
								actorId: p.actorId,
								featureId: 'R03-F54',
								entityId: row.id,
								action: 'delivery_suppressed',
								latencyMs: 0,
							});
							return { id: row.id };
						},
					);
					return { id: row.id, state: 'suppressed' as const };
				}
				const delivery = await this.prepareDelivery(p, row.id);
				proof = await authority.send(p, b, delivery);
			}
			const receipt = proof.receipt;
			if (
				receipt.cardId !== row.id ||
				receipt.deliveryKey !== key ||
				receipt.channel !== b.channel ||
				receipt.destinationRef !== b.destinationRef ||
				!Ref.safeParse(receipt.providerMessageRef).success ||
				!Time.safeParse(receipt.sentAtMs).success ||
				receipt.sentAtMs < b.notBeforeMs ||
				receipt.sentAtMs >= b.expiresAtMs ||
				!Hex.safeParse(proof.body.keyId).success ||
				!Hex.safeParse(proof.body.requestDigest).success ||
				!/^[a-f0-9]{128}$/.test(proof.signature)
			)
				throw fail('HITL_DELIVERY_INVALID', 'Signed provider delivery proof does not match card.');
			await this.coordinator.execute(
				{
					...p,
					operation: 'f54.delivery.settle',
					idempotencyKey: key,
					request: { cardId: row.id, receiptDigest: hash(receipt) },
				},
				async (db) => {
					const evidenceTable = qualifyNrj8nTable(db, 'nrj8n_f54_delivery_evidence');
					const inserted = await db.query(
						`INSERT INTO ${evidenceTable}(tenant_id,card_id,receipt,proof) VALUES($1,$2,$3::jsonb,$4::jsonb) ON CONFLICT DO NOTHING RETURNING card_id`,
						[p.tenantId, row.id, canonicalNrj8nJson(receipt), canonicalNrj8nJson(proof)],
					);
					if (inserted.rowCount !== 1) {
						const prior = (
							await db.query<{ receipt: CardDeliveryReceipt }>(
								`SELECT receipt FROM ${evidenceTable} WHERE tenant_id=$1 AND card_id=$2`,
								[p.tenantId, row.id],
							)
						).rows[0];
						if (!prior || hash(prior.receipt) !== hash(receipt))
							throw fail('HITL_DELIVERY_INVALID', 'Provider delivery receipt changed.');
					}
					if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
						throw fail('HITL_DELIVERY_LEASE_LOST', 'Delivery lease lost.');
					await new PostgresUsageLedgerRepository(db).append({
						tenantId: p.tenantId,
						actorId: p.actorId,
						featureId: 'R03-F54',
						entityId: row.id,
						action: 'delivery_verified',
						latencyMs: 0,
					});
					return { id: row.id };
				},
			);
			return {
				id: row.id,
				state: 'delivered' as const,
				providerMessageRef: receipt.providerMessageRef,
			};
		} catch (e) {
			await box.retry(
				p.tenantId,
				claim.id,
				claim.leaseId,
				Math.min(300, 2 ** Math.min(claim.attempts, 8)),
			);
			throw e;
		}
	}
	/** Host must verify the provider webhook signature and map its identity to
	 * this authenticated principal/channel before calling. No caller roles. */
	async update(
		p: Principal,
		channel: CardChannel,
		idempotencyKey: string,
		raw: unknown,
		expectedApprovalId?: string,
	) {
		validatePrincipal(p);
		const input = UpdateHitlApprovalCardSchema.parse(raw),
			id = Id.parse(input.token.slice(0, 36));
		const row = await loadRow(this.db, p, id);
		if (!row) throw fail('HITL_CARD_NOT_FOUND', 'Card unavailable.', 404);
		const b = row.binding_json;
		if (
			b.recipientActorId !== p.actorId ||
			b.channel !== channel ||
			(expectedApprovalId !== undefined && b.approvalId !== expectedApprovalId)
		)
			throw fail('HITL_TOKEN_INVALID', 'Approval token is not authorized.', 403);
		const signer = await this.authority.resolveKey(p, b.keyId);
		if (!validKey(signer) || signer.keyId !== b.keyId)
			throw fail('HITL_SIGNER_UNAVAILABLE', 'Card signer unavailable.', 503);
		try {
			verifyApprovalCard(input.token, b, signer.secret, p, channel, await clock(this.db));
		} catch {
			throw fail('HITL_TOKEN_INVALID', 'Approval token is not authorized.', 403);
		}
		await this.plan(p, requestFrom(b), 'decide', b);
		const digest = hash({ id, action: input.action, editSummary: input.editSummary ?? null });
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f54.redeem',
				idempotencyKey,
				request: { id, digest },
			},
			async (db) => {
				const current = await loadRow(db, p, id, true);
				if (!current || current.status !== 'queued' || hash(current.binding_json) !== hash(b))
					throw fail('HITL_CARD_CONSUMED', 'Card no longer available.');
				const now = await clock(db);
				try {
					verifyApprovalCard(input.token, b, signer.secret, p, channel, now);
				} catch {
					throw fail('HITL_TOKEN_INVALID', 'Approval token expired or changed.', 403);
				}
				const receipt = await this.authority.commitDecision(
					db,
					p,
					b,
					input.action,
					input.editSummary ?? null,
				);
				if (
					receipt.approvalId !== b.approvalId ||
					!Number.isSafeInteger(receipt.approvalVersion) ||
					receipt.approvalVersion <= b.approvalVersion ||
					!Hex.safeParse(receipt.decisionDigest).success ||
					(input.action === 'edit'
						? receipt.outcome !== 'edit_requested'
						: input.action === 'reject'
							? receipt.outcome !== 'rejected'
							: !['pending', 'approved'].includes(receipt.outcome))
				) {
					throw fail(
						'HITL_RECEIPT_INVALID',
						'Canonical approval receipt did not match the requested action.',
					);
				}
				const evidence = {
					approvalId: receipt.approvalId,
					approvalVersion: receipt.approvalVersion,
					outcome: receipt.outcome,
					decisionDigest: receipt.decisionDigest,
				};
				const auditSignature = createHmac('sha256', signer.secret)
					.update(
						'nrj8n-f54-audit-v1\n' +
							canonicalNrj8nJson({ binding: b, digest, receipt: evidence, decidedAtMs: now }),
					)
					.digest('hex');
				const saved = await db.query(
					`UPDATE ${table(db)} SET status='consumed',decision_json=$3::jsonb,request_digest=$4,audit_signature=$5,decided_at_ms=$6
				 WHERE tenant_id=$1 AND id=$2 AND status='queued' RETURNING id`,
					[p.tenantId, id, canonicalNrj8nJson(evidence), digest, auditSignature, now],
				);
				if (saved.rowCount !== 1) throw fail('HITL_CARD_CONSUMED', 'Card no longer available.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F54',
					entityId: id,
					action: input.action,
					latencyMs: 0,
				});
				return { ...evidence, auditSignature, decidedAtMs: now };
			},
		);
	}
}
