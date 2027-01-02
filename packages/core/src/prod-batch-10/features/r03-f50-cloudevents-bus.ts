import { createHash, randomUUID, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	type Nrj8nJson,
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
	PORTFOLIO_PREFIXES,
	portfolioDigest,
	portfolioIdentity,
	portfolioSubject,
	validPortfolioType,
	validTraceparent,
	verifyPortfolioWebhook,
	verifyJetStreamReceipt,
	buildJetStreamPublish,
	type PortfolioCloudEvent,
	type JetStreamBinding,
	type JetStreamReceipt,
} from './r03-f50-portfolio-protocol';

export const PORTFOLIO_BUS_EVENT_TYPE =
	'com.kestrel.r03.unified_cloudevents_portfolio_event_bus.v1';
export { PORTFOLIO_PREFIXES };
const Ref = z.string().regex(/^[A-Za-z0-9_.-]{1,160}$/),
	Id = z.string().uuid(),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Json = z.custom<Nrj8nJson>((v) => {
	try {
		return Buffer.byteLength(canonicalNrj8nJson(v), 'utf8') <= 262144;
	} catch {
		return false;
	}
});
const EventText = z
	.string()
	.min(1)
	.max(256)
	.refine((value) =>
		Array.from(value).every((c) => {
			const code = c.charCodeAt(0);
			return code >= 32 && code !== 127;
		}),
	);
export const CreatePortfolioEventSchema = z
	.object({
		specversion: z.literal('1.0'),
		id: EventText,
		source: EventText,
		type: z.string().refine(validPortfolioType),
		time: z.string().datetime({ offset: true }),
		datacontenttype: z.literal('application/json'),
		traceparent: z.string().refine(validTraceparent),
		subject: EventText.optional(),
		data: Json,
	})
	.strict();
export const UpdatePortfolioEventSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('replay') })
	.strict();
type Principal = { tenantId: string; actorId: string };
type SignedReceipt = { receipt: JetStreamReceipt; signature: string };
type Lookup = { state: 'absent' } | { state: 'unknown' } | ({ state: 'found' } & SignedReceipt);
type DeliveryRow = Record<string, unknown> & {
	id: string;
	source_repo: string;
	event_identity: string;
	event_digest: string;
	canonical_job_id: string;
	canonical_event_ref: string;
	message_id: string;
	subject: string;
	traceparent: string;
	status: 'queued' | 'retrying' | 'dlq' | 'delivered';
	version: number;
	cycle: number;
	attempts: number;
	max_attempts: number;
	dlq_until: Date | string | null;
	dlq_deadline: Date | string | null;
	receipt_json: JetStreamReceipt | null;
	receipt_signature: string | null;
};
type DedupRow = Record<string, unknown> & {
	delivery_id: string;
	event_digest: string;
	active: boolean;
};
export type CreatePortfolioEventInput = z.infer<typeof CreatePortfolioEventSchema>;
export type UpdatePortfolioEventInput = z.infer<typeof UpdatePortfolioEventSchema>;
export interface PortfolioBusAuthority {
	/** Tenant/source-bound webhook key, resolved by authenticated connector. */
	resolveWebhookKey(p: Principal, sourceRepo: string): Promise<Buffer | null>;
	authorizeIngress(
		p: Principal,
		sourceRepo: string,
		event: PortfolioCloudEvent,
	): Promise<{ maxAttempts: number } | null>;
	authorize(
		p: Principal,
		action: 'read' | 'replay' | 'dispatch' | 'purge',
		deliveryId?: string,
	): Promise<boolean>;
	/** Canonical F02 DB-only ingress adapter, same transaction. Preserve
	 * original source/id/type/data and traceparent as immutable provenance.
	 * F50 stores only canonical job/ref plus digest, not a second data store. */
	admitCanonical(
		db: SqlQueryExecutor,
		p: Principal,
		event: PortfolioCloudEvent,
		deliveryId: string,
	): Promise<{ jobId: string; eventRef: string; eventDigest: string }>;
	/** F02 adapter records the transport-owned canonical state in the same
	 * transaction; do not enqueue a second generic F02 transport. */
	recordCanonicalOutcome(
		db: SqlQueryExecutor,
		p: Principal,
		jobId: string,
		outcome: {
			status: 'queued' | 'retrying' | 'dlq' | 'delivered';
			cycle: number;
			attempts: number;
			receiptDigest: string | null;
		},
	): Promise<void>;
	readCanonical(p: Principal, jobId: string, eventRef: string): Promise<PortfolioCloudEvent | null>;
	/** Native JetStream transport must verify durable message-id dedup/lookup.
	 * Default short broker duplicate windows alone are not sufficient. */
	canPublishIdempotently(p: Principal, binding: JetStreamBinding): Promise<boolean>;
	lookup(p: Principal, binding: JetStreamBinding): Promise<Lookup>;
	publish(
		p: Principal,
		binding: JetStreamBinding,
		request: ReturnType<typeof buildJetStreamPublish>,
	): Promise<SignedReceipt>;
	resolveSigner(p: Principal, keyId: string): Promise<KeyObject | null>;
}
export class PortfolioBusError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'PortfolioBusError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new PortfolioBusError(status, code, message);
const deliveries = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_portfolio_deliveries_f50');
const dedup = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_portfolio_dedup_f50');
const nonces = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_portfolio_nonces_f50');
const topic = 'nrj8n.portfolio.publish';
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
async function clock(db: SqlQueryExecutor) {
	const row = (
		await db.query<{ ms: string | number }>(
			'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
		)
	).rows[0];
	const ms = Number(row?.ms);
	if (!Number.isSafeInteger(ms)) throw Error('Database clock unavailable.');
	return ms;
}
function eventOf(raw: unknown): PortfolioCloudEvent {
	const parsed = CreatePortfolioEventSchema.parse(raw),
		{ subject, ...fields } = parsed;
	return { ...fields, ...(subject === undefined ? {} : { subject }) };
}
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		(
			await db.query<DeliveryRow>(
				`SELECT * FROM ${deliveries(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
function binding(p: Principal, r: DeliveryRow): JetStreamBinding {
	return {
		tenantId: p.tenantId,
		deliveryId: r.id,
		canonicalJobId: r.canonical_job_id,
		messageId: r.message_id,
		subject: r.subject,
		eventDigest: r.event_digest,
	};
}
function dto(r: DeliveryRow) {
	return {
		id: r.id,
		canonicalJobId: r.canonical_job_id,
		traceparent: r.traceparent,
		subject: r.subject,
		status: r.status,
		version: r.version,
		cycle: r.cycle,
		attempts: r.attempts,
		dlqUntil: r.dlq_until === null ? null : new Date(r.dlq_until).toISOString(),
		brokerSequence: r.receipt_json?.sequence ?? null,
		dispatchDurationMs: r.receipt_json?.durationMs ?? null,
	};
}
async function queue(db: SqlQueryExecutor, p: Principal, id: string, cycle: number) {
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f50:' + id + ':' + cycle,
		topic,
		payload: { deliveryId: id, cycle },
	});
}
export class PortfolioBusService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: PortfolioBusAuthority,
	) {}
	private async authorize(
		p: Principal,
		action: 'read' | 'replay' | 'dispatch' | 'purge',
		id?: string,
	) {
		scope(p);
		if (!Object.is(await this.authority.authorize(p, action, id), true))
			throw fail('PORTFOLIO_ACCESS_DENIED', 'Portfolio access denied.', 403);
	}
	/** Raw signed bytes from the actual connector ingress, not reconstructed
	 * JSON or a caller-asserted tenant. Nonce and event dedup commit with F02. */
	async create(
		p: Principal,
		sourceRepo: string,
		timestampMs: number,
		nonce: string,
		signature: string,
		raw: Buffer,
	) {
		scope(p);
		Ref.parse(sourceRepo);
		const secret = await this.authority.resolveWebhookKey(p, sourceRepo);
		if (!secret) throw fail('PORTFOLIO_SIGNER_UNAVAILABLE', 'Webhook signer unavailable.', 503);
		try {
			verifyPortfolioWebhook(
				{ tenantId: p.tenantId, sourceRepo, timestampMs, nonce },
				raw,
				signature,
				secret,
				await clock(this.db),
			);
		} catch {
			throw fail('PORTFOLIO_WEBHOOK_INVALID', 'Webhook signature or time invalid.', 403);
		}
		const event = eventOf(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw))),
			policy = await this.authority.authorizeIngress(p, sourceRepo, event);
		if (
			!policy ||
			!Number.isInteger(policy.maxAttempts) ||
			policy.maxAttempts < 1 ||
			policy.maxAttempts > 10
		)
			throw fail('PORTFOLIO_SOURCE_DENIED', 'Event source/type not authorized.', 403);
		const eventDigest = portfolioDigest(event),
			identity = portfolioIdentity(p.tenantId, sourceRepo, event),
			rawDigest = createHash('sha256').update(raw).digest('hex');
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f50.ingress',
				idempotencyKey: portfolioDigest([sourceRepo, nonce]),
				request: { sourceRepo, nonce, rawDigest, eventDigest },
			},
			async (db) => {
				const id = randomUUID();
				const inserted = await db.query(
					`INSERT INTO ${dedup(db)}(tenant_id,event_identity,delivery_id,event_digest,expires_at)
			 VALUES($1,$2,$3,$4,clock_timestamp()+interval '7 days') ON CONFLICT DO NOTHING RETURNING delivery_id`,
					[p.tenantId, identity, id, eventDigest],
				);
				let deliveryId: string = id,
					newAdmission = inserted.rowCount === 1;
				if (!newAdmission) {
					const prior = (
						await db.query<DedupRow>(
							`SELECT delivery_id,event_digest,expires_at>clock_timestamp() AS active FROM ${dedup(db)} WHERE tenant_id=$1 AND event_identity=$2 FOR UPDATE`,
							[p.tenantId, identity],
						)
					).rows[0];
					if (!prior) throw fail('PORTFOLIO_DEDUP_CONFLICT', 'Dedup identity unavailable; retry.');
					if (prior.active) {
						if (prior.event_digest !== eventDigest)
							throw fail(
								'PORTFOLIO_EVENT_CONFLICT',
								'Source/id already identifies a different payload.',
							);
						deliveryId = prior.delivery_id;
					} else {
						const old = await read(db, p, prior.delivery_id);
						if (
							!old ||
							!['delivered', 'dlq'].includes(old.status) ||
							(old.status === 'dlq' &&
								(old.dlq_until === null || new Date(old.dlq_until).valueOf() > (await clock(db))))
						)
							throw fail('PORTFOLIO_PREVIOUS_PENDING', 'Prior event remains recoverable.');
						await db.query(
							`UPDATE ${dedup(db)} SET delivery_id=$3,event_digest=$4,expires_at=clock_timestamp()+interval '7 days' WHERE tenant_id=$1 AND event_identity=$2`,
							[p.tenantId, identity, id, eventDigest],
						);
						newAdmission = true;
					}
				}
				const reserved = await db.query(
					`INSERT INTO ${nonces(db)}(tenant_id,source_repo,nonce,raw_digest,delivery_id,expires_at)
			 VALUES($1,$2,$3,$4,$5,clock_timestamp()+interval '7 days') ON CONFLICT DO NOTHING RETURNING nonce`,
					[p.tenantId, sourceRepo, nonce, rawDigest, deliveryId],
				);
				if (reserved.rowCount !== 1) {
					const old = (
						await db.query<{ raw_digest: string; delivery_id: string }>(
							`SELECT raw_digest,delivery_id FROM ${nonces(db)} WHERE tenant_id=$1 AND source_repo=$2 AND nonce=$3`,
							[p.tenantId, sourceRepo, nonce],
						)
					).rows[0];
					if (!old || old.raw_digest !== rawDigest || old.delivery_id !== deliveryId)
						throw fail('PORTFOLIO_NONCE_CONFLICT', 'Webhook nonce already used.');
				}
				if (newAdmission) {
					const canonical = await this.authority.admitCanonical(db, p, event, id);
					if (
						!Ref.safeParse(canonical.jobId).success ||
						!Ref.safeParse(canonical.eventRef).success ||
						canonical.eventDigest !== eventDigest
					)
						throw fail(
							'PORTFOLIO_CANONICAL_ADMISSION_INVALID',
							'Canonical F02 admission receipt mismatch.',
						);
					const messageId = portfolioDigest([
						'f50-message',
						p.tenantId,
						id,
						canonical.jobId,
						eventDigest,
					]);
					await db.query(
						`INSERT INTO ${deliveries(db)}(id,tenant_id,source_repo,event_identity,event_digest,canonical_job_id,canonical_event_ref,message_id,subject,traceparent,status,max_attempts)
				 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'queued',$11)`,
						[
							id,
							p.tenantId,
							sourceRepo,
							identity,
							eventDigest,
							canonical.jobId,
							canonical.eventRef,
							messageId,
							portfolioSubject(p.tenantId, event.type),
							event.traceparent,
							policy.maxAttempts,
						],
					);
					await queue(db, p, id, 1);
					await new PostgresUsageLedgerRepository(db).append({
						tenantId: p.tenantId,
						actorId: p.actorId,
						featureId: 'R03-F50',
						entityId: id,
						action: 'admit',
						latencyMs: 0,
					});
				}
				return { deliveryId, deduplicated: !newAdmission };
			},
		);
	}
	async getById(p: Principal, id: string) {
		Id.parse(id);
		await this.authorize(p, 'read', id);
		const r = await read(this.db, p, id);
		return r ? dto(r) : null;
	}
	async dispatch(p: Principal) {
		await this.authorize(p, 'dispatch');
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(p.tenantId, 1, 60, topic);
		if (!claim) return null;
		const payload = z
			.object({ deliveryId: Id, cycle: z.number().int().positive() })
			.strict()
			.parse(claim.payload);
		const r = await read(this.db, p, payload.deliveryId);
		if (!r || r.cycle !== payload.cycle || !['queued', 'retrying'].includes(r.status))
			throw fail('PORTFOLIO_LEASE_INVALID', 'Portfolio dispatch intent changed.');
		await this.authorize(p, 'dispatch', r.id);
		const b = binding(p, r);
		let signed: SignedReceipt | null = null,
			reason = 'transport_failed';
		try {
			reason = 'canonical_mismatch';
			const event = eventOf(
					await this.authority.readCanonical(p, r.canonical_job_id, r.canonical_event_ref),
				),
				request = buildJetStreamPublish(b, event);
			reason = 'transport_failed';
			const prior = await this.authority.lookup(p, b);
			if (prior.state !== 'found' && prior.state !== 'absent') {
				reason = 'provider_unknown';
				throw Error(reason);
			}
			if (prior.state === 'absent' && claim.attempts > r.max_attempts)
				throw Error('Delivery attempts exhausted.');
			if (
				prior.state === 'absent' &&
				!Object.is(await this.authority.canPublishIdempotently(p, b), true)
			) {
				reason = 'unsafe_provider';
				throw Error(reason);
			}
			const candidate =
				prior.state === 'found' ? prior : await this.authority.publish(p, b, request);
			const signer = await this.authority.resolveSigner(p, candidate.receipt.keyId);
			reason = 'invalid_receipt';
			if (!signer) throw Error('Signer unavailable.');
			verifyJetStreamReceipt(candidate.receipt, b, candidate.signature, signer);
			signed = candidate;
		} catch {
			/* Persist only sanitized outcome; never log event data or bearer. */
		}
		const answer = await this.coordinator.execute(
			{
				...p,
				operation: 'f50.delivery',
				idempotencyKey: portfolioDigest([claim.id, claim.leaseId]),
				request: {
					id: r.id,
					cycle: r.cycle,
					lease: claim.leaseId,
					receiptDigest: signed
						? portfolioDigest({ receipt: signed.receipt, signature: signed.signature })
						: null,
					reason: signed ? null : reason,
				},
			},
			async (db) => {
				const current = await read(db, p, r.id, true);
				const lease = (
					await db.query<{ attempts: number }>(
						`SELECT attempts FROM ${qualifyNrj8nTable(db, 'nrj8n_mutation_outbox')} WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4 AND delivered_at IS NULL AND lease_until>clock_timestamp() FOR UPDATE`,
						[p.tenantId, claim.id, claim.leaseId, topic],
					)
				).rows[0];
				if (
					!current ||
					!lease ||
					current.cycle !== r.cycle ||
					!['queued', 'retrying'].includes(current.status) ||
					lease.attempts <= current.attempts
				)
					throw fail('PORTFOLIO_LEASE_LOST', 'Delivery lease or state changed.');
				const status = signed
					? 'delivered'
					: lease.attempts >= current.max_attempts
						? 'dlq'
						: 'retrying';
				const outbox = new PostgresNrj8nOutbox(db);
				const settled =
					status === 'retrying'
						? await outbox.retry(
								p.tenantId,
								claim.id,
								claim.leaseId,
								Math.min(300, 2 ** lease.attempts),
							)
						: await outbox.complete(p.tenantId, claim.id, claim.leaseId);
				if (!settled) throw fail('PORTFOLIO_LEASE_LOST', 'Delivery lease expired.');
				await db.query(
					`UPDATE ${deliveries(db)} SET status=$3,version=version+1,attempts=$4,dlq_until=CASE WHEN $3='dlq' THEN COALESCE(dlq_deadline,statement_timestamp()+interval '72 hours') ELSE NULL END,
			 dlq_deadline=CASE WHEN $3='dlq' THEN COALESCE(dlq_deadline,statement_timestamp()+interval '72 hours') ELSE dlq_deadline END,
			 receipt_json=$5::jsonb,receipt_signature=$6,last_error=$7 WHERE tenant_id=$1 AND id=$2`,
					[
						p.tenantId,
						r.id,
						status,
						lease.attempts,
						signed ? canonicalNrj8nJson(signed.receipt) : null,
						signed?.signature ?? null,
						signed ? null : reason,
					],
				);
				await this.authority.recordCanonicalOutcome(db, p, r.canonical_job_id, {
					status,
					cycle: r.cycle,
					attempts: lease.attempts,
					receiptDigest: signed
						? portfolioDigest({ receipt: signed.receipt, signature: signed.signature })
						: null,
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F50',
					entityId: r.id,
					action: status,
					latencyMs: 0,
				});
				return { deliveryId: r.id, status, attempts: lease.attempts };
			},
		);
		return answer.result;
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const input = UpdatePortfolioEventSchema.parse(raw);
		await this.authorize(p, 'replay', id);
		return await this.coordinator.execute(
			{ ...p, operation: 'f50.replay', idempotencyKey: key, request: { id, ...input } },
			async (db) => {
				const r = await read(db, p, id, true);
				if (
					!r ||
					r.status !== 'dlq' ||
					r.version !== input.version ||
					r.dlq_until === null ||
					new Date(r.dlq_until).valueOf() <= (await clock(db))
				)
					throw fail(
						'PORTFOLIO_REPLAY_DENIED',
						'DLQ version or 72-hour replay window unavailable.',
					);
				const cycle = r.cycle + 1;
				await db.query(
					`UPDATE ${deliveries(db)} SET status='queued',version=version+1,cycle=$3,attempts=0,dlq_until=NULL,last_error=NULL WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, cycle],
				);
				await this.authority.recordCanonicalOutcome(db, p, r.canonical_job_id, {
					status: 'queued',
					cycle,
					attempts: 0,
					receiptDigest: null,
				});
				await queue(db, p, id, cycle);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F50',
					entityId: id,
					action: 'replay',
					latencyMs: 0,
				});
				return { deliveryId: id, cycle, status: 'queued' };
			},
		);
	}
	async purgeExpired(p: Principal) {
		await this.authorize(p, 'purge');
		const removed = await this.db.query(
			`DELETE FROM ${dedup(this.db)} AS d USING ${deliveries(this.db)} AS e WHERE d.tenant_id=$1 AND e.tenant_id=d.tenant_id AND e.id=d.delivery_id
		 AND d.expires_at<=clock_timestamp() AND (e.status='delivered' OR (e.status='dlq' AND e.dlq_until<=clock_timestamp())) RETURNING d.delivery_id`,
			[p.tenantId],
		);
		const nonceRows = await this.db.query(
			`DELETE FROM ${nonces(this.db)} WHERE tenant_id=$1 AND expires_at<=clock_timestamp() RETURNING nonce`,
			[p.tenantId],
		);
		return { dedupExpired: removed.rowCount, noncesExpired: nonceRows.rowCount };
	}
}
