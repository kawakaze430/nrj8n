import { z } from 'zod';
import { randomUUID, randomBytes, type KeyObject } from 'node:crypto';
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
	validMailDomain,
	emailDigest,
	replyAlias,
	verifyReplyAlias,
	verifyInboundMail,
	verifyRelayReceipt,
	type ReplyBinding,
	type RelayBinding,
	type RelayReceipt,
} from './r03-f26-mail-protocol';

export const BRANDED_EMAIL_EVENT_TYPE =
	'com.kestrel.r03.r25_branded_email_edge_inbound_reply_pipe.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Id = z.string().uuid();
const Profile = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		profileRef: Ref,
		profileRevision: Ref,
		recipientRef: Ref,
		contentRef: Ref,
		contentDigest: Hex,
		senderDomain: z.string().refine(validMailDomain),
		replyDomain: z.string().refine(validMailDomain),
		dkimSelector: Ref,
		dkimPublicKeyDigest: Hex,
		dkimAlgorithm: z.enum(['rsa-sha256', 'ed25519-sha256']),
		dnsOwnershipVerified: z.literal(true),
		dmarcAligned: z.literal(true),
		mtaStsEnforced: z.literal(true),
	})
	.strict();
export const CreateBrandedEmailSchema = z
	.object({ workspaceId: Ref, profileRef: Ref, recipientRef: Ref, contentRef: Ref })
	.strict();
export const UpdateBrandedEmailSchema = z.discriminatedUnion('kind', [
	z
		.object({
			kind: z.literal('reply'),
			messageId: Id,
			eventId: Ref,
			providerMessageRef: Ref,
			peerRef: Ref,
			replyAlias: z.string().max(320),
			replyRef: Ref,
			replyDigest: Hex,
		})
		.strict(),
	z
		.object({
			kind: z.enum(['delivered', 'bounced']),
			messageId: Id,
			eventId: Ref,
			providerMessageRef: Ref,
		})
		.strict(),
]);
type Principal = { tenantId: string; actorId: string };
export type CreateBrandedEmailInput = z.infer<typeof CreateBrandedEmailSchema>;
type Input = CreateBrandedEmailInput;
export type VerifiedMailProfile = z.infer<typeof Profile>;
export type UpdateBrandedEmailInput = z.infer<typeof UpdateBrandedEmailSchema>;
type Inbound = UpdateBrandedEmailInput;
type Signed = { receipt: RelayReceipt; signature: string };
type Lookup = { state: 'absent' } | { state: 'unknown' } | ({ state: 'found' } & Signed);
type Key = { keyId: string; key: Buffer };
type Row = Record<string, unknown> & {
	id: string;
	workspace_id: string;
	profile_json: VerifiedMailProfile;
	profile_digest: string;
	reply_nonce: string;
	reply_key_id: string;
	reply_expires_ms: string | number;
	alias_digest: string;
	status: 'queued' | 'enqueued' | 'delivered' | 'bounced';
	receipt_json: RelayReceipt | null;
	receipt_signature: string | null;
};
export interface BrandedEmailAuthority {
	authorize(
		p: Principal,
		w: string,
		action: 'queue' | 'read' | 'dispatch' | 'reply',
	): Promise<boolean>;
	authorizeWorker(p: Principal): Promise<boolean>;
	/** Native R25 verifies actual sender identity, DNS domain/$selector DKIM
	 * public key, recipient authorization, canonical content and MTA-STS. */
	prepare(p: Principal, input: Input): Promise<VerifiedMailProfile | null>;
	replyKey(p: Principal, keyId?: string): Promise<Key | null>;
	inboundWebhookKey(p: Principal): Promise<Buffer | null>;
	authorizeInbound(p: Principal, event: Inbound, profile: VerifiedMailProfile): Promise<boolean>;
	lookup(p: Principal, b: RelayBinding): Promise<Lookup>;
	/** Native R25 provider must enforce stable idempotent delivery and actual
	 * DKIM/MTA-STS; no fake HMAC DKIM or direct unauthenticated SMTP. */
	enqueueIdempotent(
		p: Principal,
		b: RelayBinding,
		profile: VerifiedMailProfile,
		replyTo: string,
	): Promise<Signed>;
	resolveSigner(p: Principal, keyId: string): Promise<KeyObject | null>;
}
export class BrandedEmailError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'BrandedEmailError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new BrandedEmailError(status, code, message);
const messages = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_comms_delivery_log_f26');
const inbound = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_r25_inbound_f26');
const topic = 'nrj8n.r25.enqueue';
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const r = (
		await db.query<Row>(
			`SELECT * FROM ${messages(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!r) throw fail('MAIL_NOT_FOUND', 'Mail record unavailable.', 404);
	return r;
}
async function clock(db: SqlQueryExecutor) {
	const n = Number(
		(
			await db.query<{ ms: string | number }>(
				'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
			)
		).rows[0]?.ms,
	);
	if (!Number.isSafeInteger(n)) throw Error('Database clock unavailable.');
	return n;
}
function replyBinding(p: Principal, r: Row): ReplyBinding {
	return {
		tenantId: p.tenantId,
		messageId: r.id,
		recipientRef: r.profile_json.recipientRef,
		nonce: r.reply_nonce,
		expiresAtMs: Number(r.reply_expires_ms),
		replyDomain: r.profile_json.replyDomain,
	};
}
function relayBinding(p: Principal, r: Row): RelayBinding {
	return {
		tenantId: p.tenantId,
		messageId: r.id,
		profileDigest: r.profile_digest,
		contentDigest: r.profile_json.contentDigest,
		replyAliasDigest: r.alias_digest,
		operationId: emailDigest(['f26-enqueue', p.tenantId, r.id]),
	};
}
function validKey(k: Key | null): k is Key {
	return !!k && Ref.safeParse(k.keyId).success && Buffer.isBuffer(k.key) && k.key.length >= 32;
}
export class BrandedEmailService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: BrandedEmailAuthority,
	) {}
	private async authorize(p: Principal, w: string, a: 'queue' | 'read' | 'dispatch' | 'reply') {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, w, a), true))
			throw fail('MAIL_ACCESS_DENIED', 'Mail workspace access denied.', 403);
	}
	async create(p: Principal, key: string, raw: unknown) {
		const i = CreateBrandedEmailSchema.parse(raw);
		await this.authorize(p, i.workspaceId, 'queue');
		const profile = Profile.parse(await this.authority.prepare(p, i));
		if (
			profile.tenantId !== p.tenantId ||
			profile.workspaceId !== i.workspaceId ||
			profile.profileRef !== i.profileRef ||
			profile.recipientRef !== i.recipientRef ||
			profile.contentRef !== i.contentRef
		)
			throw fail('MAIL_PROFILE_SCOPE', 'Native sender/recipient/content scope mismatch.', 403);
		const secret = await this.authority.replyKey(p);
		if (!validKey(secret)) throw fail('MAIL_KEY_UNAVAILABLE', 'Reply key unavailable.', 503);
		const profileDigest = emailDigest(profile);
		return await this.coordinator.execute(
			{ ...p, operation: 'f26.queue', idempotencyKey: key, request: { ...i, profileDigest } },
			async (db) => {
				const id = randomUUID(),
					nonce = randomBytes(16).toString('hex'),
					expiresAtMs = (await clock(db)) + 604800000;
				const alias = replyAlias(
					{
						tenantId: p.tenantId,
						messageId: id,
						recipientRef: i.recipientRef,
						nonce,
						expiresAtMs,
						replyDomain: profile.replyDomain,
					},
					secret.key,
				);
				await db.query(
					`INSERT INTO ${messages(db)}(id,tenant_id,workspace_id,profile_json,profile_digest,reply_nonce,reply_key_id,reply_expires_ms,alias_digest,status)
			 VALUES($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,'queued')`,
					[
						id,
						p.tenantId,
						i.workspaceId,
						canonicalNrj8nJson(profile),
						profileDigest,
						nonce,
						secret.keyId,
						expiresAtMs,
						emailDigest(alias),
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: id,
					topic,
					payload: { id },
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F26',
					entityId: id,
					action: 'queued',
					latencyMs: 0,
				});
				return { id, status: 'queued' };
			},
		);
	}
	async dispatch(p: Principal) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorizeWorker(p), true))
			throw fail('MAIL_WORKER_DENIED', 'R25 worker access denied.', 403);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 60, topic);
		if (!claim) return null;
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await read(this.db, p, id);
			await this.authorize(p, r.workspace_id, 'dispatch');
			if (r.status !== 'queued') {
				await box.complete(p.tenantId, claim.id, claim.leaseId);
				return { id, status: r.status };
			}
			const b = relayBinding(p, r),
				prior = await this.authority.lookup(p, b);
			if (prior.state !== 'found' && prior.state !== 'absent')
				throw fail('MAIL_RELAY_UNKNOWN', 'Relay state unknown; no blind resend.', 503);
			let signed: Signed;
			if (prior.state === 'found') {
				// Recover a provider-confirmed send even if the configuration subsequently rotates.
				signed = prior;
			} else {
				const live = Profile.parse(
					await this.authority.prepare(p, {
						workspaceId: r.workspace_id,
						profileRef: r.profile_json.profileRef,
						recipientRef: r.profile_json.recipientRef,
						contentRef: r.profile_json.contentRef,
					}),
				);
				if (emailDigest(live) !== r.profile_digest)
					throw fail('MAIL_PROFILE_CHANGED', 'Sender profile or content changed.');
				const key = await this.authority.replyKey(p, r.reply_key_id);
				if (!validKey(key) || key.keyId !== r.reply_key_id)
					throw fail('MAIL_KEY_UNAVAILABLE', 'Reply key unavailable.', 503);
				const alias = replyAlias(replyBinding(p, r), key.key);
				if (
					emailDigest(alias) !== r.alias_digest ||
					(await clock(this.db)) >= Number(r.reply_expires_ms)
				)
					throw fail('MAIL_ALIAS_CHANGED', 'Reply binding unavailable.');
				signed = await this.authority.enqueueIdempotent(p, b, live, alias);
			}
			const signer = await this.authority.resolveSigner(p, signed.receipt.keyId);
			if (
				!signer ||
				signed.receipt.dkimAlgorithm !== r.profile_json.dkimAlgorithm ||
				!Ref.safeParse(signed.receipt.providerMessageRef).success
			)
				throw fail('MAIL_RECEIPT_INVALID', 'Verified relay receipt unavailable.');
			verifyRelayReceipt(signed.receipt, b, signed.signature, signer);
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f26.relay',
					idempotencyKey: emailDigest([claim.id, claim.leaseId]),
					request: { id, receiptDigest: emailDigest(signed) },
				},
				async (db) => {
					const current = await read(db, p, id, true);
					if (current.status !== 'queued')
						throw fail('MAIL_STATE_CHANGED', 'Delivery already changed.');
					if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
						throw fail('MAIL_LEASE_LOST', 'Relay lease expired.');
					await db.query(
						`UPDATE ${messages(db)} SET status='enqueued',receipt_json=$3::jsonb,receipt_signature=$4 WHERE tenant_id=$1 AND id=$2`,
						[p.tenantId, id, canonicalNrj8nJson(signed.receipt), signed.signature],
					);
					return { id, status: 'enqueued' };
				},
			);
		} catch (e) {
			await box.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw e;
		}
	}
	async update(p: Principal, timestampMs: number, signature: string, raw: Buffer) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		const webhookKey = await this.authority.inboundWebhookKey(p);
		if (!webhookKey) throw fail('MAIL_WEBHOOK_DENIED', 'Inbound relay key unavailable.', 403);
		try {
			verifyInboundMail(p.tenantId, timestampMs, raw, signature, webhookKey, await clock(this.db));
		} catch {
			throw fail('MAIL_WEBHOOK_DENIED', 'Inbound webhook signature or time invalid.', 403);
		}
		const event = UpdateBrandedEmailSchema.parse(
				JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)),
			),
			r = await read(this.db, p, event.messageId);
		await this.authorize(p, r.workspace_id, 'reply');
		if (
			!r.receipt_json ||
			r.receipt_json.providerMessageRef !== event.providerMessageRef ||
			!Object.is(await this.authority.authorizeInbound(p, event, r.profile_json), true)
		)
			throw fail('MAIL_INBOUND_SCOPE', 'Inbound sender or message reference mismatch.', 403);
		if (event.kind === 'reply') {
			const key = await this.authority.replyKey(p, r.reply_key_id);
			if (
				!validKey(key) ||
				key.keyId !== r.reply_key_id ||
				event.peerRef !== r.profile_json.recipientRef
			)
				throw fail('MAIL_INBOUND_SCOPE', 'Reply participant or key mismatch.', 403);
			try {
				verifyReplyAlias(event.replyAlias, replyBinding(p, r), key.key, await clock(this.db));
			} catch {
				throw fail('MAIL_INBOUND_SCOPE', 'Reply alias invalid.', 403);
			}
		}
		const digest = emailDigest(event);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f26.inbound',
				idempotencyKey: emailDigest([event.eventId]),
				request: { id: event.messageId, digest },
			},
			async (db) => {
				const current = await read(db, p, event.messageId, true);
				if (
					!current.receipt_json ||
					current.receipt_json.providerMessageRef !== event.providerMessageRef ||
					(event.kind === 'reply' && (await clock(db)) >= Number(current.reply_expires_ms))
				)
					throw fail('MAIL_STATE_CHANGED', 'Relay state changed.');
				const inserted = await db.query(
					`INSERT INTO ${inbound(db)}(tenant_id,event_id,message_id,event_kind,event_digest,reply_ref,reply_digest)
			 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING RETURNING event_id`,
					[
						p.tenantId,
						event.eventId,
						event.messageId,
						event.kind,
						digest,
						event.kind === 'reply' ? event.replyRef : null,
						event.kind === 'reply' ? event.replyDigest : null,
					],
				);
				if (inserted.rowCount !== 1) {
					const old = (
						await db.query<{ event_digest: string }>(
							`SELECT event_digest FROM ${inbound(db)} WHERE tenant_id=$1 AND event_id=$2`,
							[p.tenantId, event.eventId],
						)
					).rows[0];
					if (old?.event_digest !== digest)
						throw fail('MAIL_EVENT_CONFLICT', 'Inbound event identity changed.');
					return { id: event.messageId, duplicate: true };
				}
				if (
					current.status === 'bounced' ||
					current.status === 'queued' ||
					(event.kind === 'bounced' && current.status !== 'enqueued')
				)
					throw fail('MAIL_STATE_CHANGED', 'Inbound delivery transition not permitted.');
				if (event.kind !== 'reply' && event.kind !== current.status)
					await db.query(`UPDATE ${messages(db)} SET status=$3 WHERE tenant_id=$1 AND id=$2`, [
						p.tenantId,
						event.messageId,
						event.kind,
					]);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f26-inbound:' + emailDigest([event.eventId]),
					topic: BRANDED_EMAIL_EVENT_TYPE,
					payload: {
						messageId: event.messageId,
						eventId: event.eventId,
						kind: event.kind,
						...(event.kind === 'reply'
							? { replyRef: event.replyRef, replyDigest: event.replyDigest }
							: {}),
					},
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F26',
					entityId: event.messageId,
					action: event.kind,
					latencyMs: 0,
				});
				return { id: event.messageId, duplicate: false };
			},
		);
	}
	async getById(p: Principal, id: string) {
		Id.parse(id);
		const r = await read(this.db, p, id);
		await this.authorize(p, r.workspace_id, 'read');
		const count = (
			await this.db.query<{ count: string }>(
				`SELECT count(*)::text AS count FROM ${inbound(this.db)} WHERE tenant_id=$1 AND message_id=$2 AND event_kind='reply'`,
				[p.tenantId, id],
			)
		).rows[0];
		return {
			id,
			status: r.status,
			replyCount: Number(count?.count ?? 0),
			enqueueDurationMs: r.receipt_json?.enqueueDurationMs ?? null,
		};
	}
}
