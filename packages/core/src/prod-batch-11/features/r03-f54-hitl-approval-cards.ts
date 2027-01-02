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
const PlanSchema = CreateHitlApprovalCardSchema.extend({
	tenantId: Ref,
	approvalVersion: z.number().int().positive(),
	previewKind: z.enum(HITL_PREVIEW_KINDS),
	preview: z.string().min(4).max(8000),
	previewDigest: Hex,
	destinationRef: Ref,
	notBeforeMs: Time,
	expiresAtMs: Time,
}).strict();
export type CardPlan = z.infer<typeof PlanSchema>;
export type CreateHitlApprovalCardInput = z.infer<typeof CreateHitlApprovalCardSchema>;
export type UpdateHitlApprovalCardInput = z.infer<typeof UpdateHitlApprovalCardSchema>;
type Principal = { tenantId: string; actorId: string };
type Key = { keyId: string; secret: Buffer };
type DecisionReceipt = {
	approvalId: string;
	approvalVersion: number;
	outcome: 'pending' | 'approved' | 'rejected' | 'edit_requested';
	decisionDigest: string;
};
type CardRow = Record<string, unknown> & {
	id: string;
	binding_json: CardBinding;
	status: 'scheduled' | 'queued' | 'consumed';
	decision_json: DecisionReceipt | null;
};
export interface HitlCardAuthority {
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
	): Promise<DecisionReceipt>;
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
		const candidate = PlanSchema.safeParse(await this.authority.resolvePlan(p, request, phase));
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
	/** Host must verify the provider webhook signature and map its identity to
	 * this authenticated principal/channel before calling. No caller roles. */
	async update(p: Principal, channel: CardChannel, idempotencyKey: string, raw: unknown) {
		validatePrincipal(p);
		const input = UpdateHitlApprovalCardSchema.parse(raw),
			id = Id.parse(input.token.slice(0, 36));
		const row = await loadRow(this.db, p, id);
		if (!row) throw fail('HITL_CARD_NOT_FOUND', 'Card unavailable.', 404);
		const b = row.binding_json;
		if (b.recipientActorId !== p.actorId || b.channel !== channel)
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
