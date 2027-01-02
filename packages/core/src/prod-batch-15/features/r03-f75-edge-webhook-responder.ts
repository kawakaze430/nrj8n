import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	verifySignedWebhook,
	edgeEventId,
	sealEdgePayload,
	openEdgePayload,
	envelopeDigest,
	verifyRegionalReceipt,
	type EdgeEndpointProfile,
	type EdgeIngressRequest,
	type EdgeEncryptionKey,
	type EdgeBinding,
	type EdgeEnvelope,
	type RegionalPublishReceipt,
} from './r03-f75-signed-ingress';

export const EDGE_WEBHOOK_RESPONDER_EVENT_TYPE =
	'com.kestrel.r03.visual_edge_function_trigger_sub20ms_webhook_responder.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/);
const Hex = z.string().regex(/^[a-f0-9]{64}$/);
export const CreateEdgeWebhookResponderSchema = z.object({ endpointId: Ref }).strict();
export const UpdateEdgeWebhookResponderSchema = z
	.object({ action: z.literal('verify_dispatch'), receiptId: Ref })
	.strict();
type Principal = { tenantId: string; actorId: string };
type Status = 'reserved' | 'accepted_202' | 'dispatched';
type Ack = ReturnType<typeof verifyRegionalReceipt>;
export type EdgeWebhookResponderPayload = {
	binding: EdgeBinding;
	contentType: string;
	envelope: EdgeEnvelope;
	envelopeDigest: string;
};
type EdgeRow = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	endpoint_id: string;
	region: string;
	status: Status;
	lease_id: string | null;
	version: number;
	payload_json: EdgeWebhookResponderPayload;
	receipt_json: Ack | null;
	dispatch_receipt_json: DispatchReceipt | null;
	publish_started_at: Date | null;
};
type PublishIdentity = { messageId: string; binding: EdgeBinding; envelopeDigest: string };
const DispatchReceiptSchema = z
	.object({
		tenantId: Ref,
		eventId: Hex,
		workflowId: Ref,
		region: Ref,
		stream: Ref,
		sequence: z.string().regex(/^[1-9]\d{0,19}$/),
		bodyDigest: Hex,
		executionId: Ref,
		receiptId: Ref,
		durable: z.literal(true),
	})
	.strict();
type DispatchReceipt = z.infer<typeof DispatchReceiptSchema>;
export type EdgeIngressAuthority = {
	/** Trusted server endpoint lookup derives tenant, provider keys and
	 * regional route. Never take tenant/stream/region from request headers. */
	resolveEndpoint(endpointId: string): Promise<EdgeEndpointProfile | null>;
	activeKey(tenantId: string, endpointId: string): Promise<EdgeEncryptionKey | null>;
	resolveKey(
		tenantId: string,
		endpointId: string,
		keyId: string,
	): Promise<EdgeEncryptionKey | null>;
	authorize(
		principal: Principal,
		binding: EdgeBinding,
		action: 'read' | 'retry' | 'consume' | 'dispatch_receipt',
	): Promise<boolean>;
	readDispatchReceipt(
		principal: Principal,
		binding: EdgeBinding,
		receiptId: string,
	): Promise<unknown>;
};
export type RegionalJetStreamGateway = {
	/** 'absent' requires authoritative durable identity evidence, even beyond
	 * JetStream's configured duplicate window. Unknown must not resend. */
	lookup(
		request: PublishIdentity,
	): Promise<
		{ state: 'absent' } | { state: 'unknown' } | { state: 'found'; receipt: RegionalPublishReceipt }
	>;
	/** Actual JetStream PubAck, Nats-Msg-Id and expected stream; adapter must
	 * verify stored envelope digest, including a duplicate PubAck. */
	publish(
		request: PublishIdentity,
		envelope: EdgeEnvelope,
		contentType: string,
	): Promise<RegionalPublishReceipt>;
};
export class EdgeWebhookResponderError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'EdgeWebhookResponderError';
	}
}
const hash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_edge_webhook_responder_f75');
const denied = () =>
	new EdgeWebhookResponderError(
		403,
		'EDGE_SCOPE_DENIED',
		'Webhook endpoint or worker scope denied.',
	);
function workerScope(p: Principal) {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
}
function bindingMatches(profile: EdgeEndpointProfile, binding: EdgeBinding) {
	return (
		Object.is(profile.active, true) &&
		profile.endpointId === binding.endpointId &&
		profile.tenantId === binding.tenantId &&
		profile.provider === binding.provider &&
		profile.region === binding.region &&
		profile.stream === binding.stream &&
		profile.subject === binding.subject &&
		profile.workflowId === binding.workflowId
	);
}
async function find(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	return (
		(
			await db.query<EdgeRow>(
				`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[tenantId, id],
			)
		).rows[0] ?? null
	);
}
async function reserve(
	coordinator: Nrj8nMutationCoordinator,
	profile: EdgeEndpointProfile,
	payload: EdgeWebhookResponderPayload,
) {
	const b = payload.binding,
		p = { tenantId: b.tenantId, actorId: 'edge-ingress' };
	return await coordinator.execute(
		{
			...p,
			operation: 'f75.ingress',
			idempotencyKey: b.eventId,
			request: { eventId: b.eventId, routeDigest: hash(b), contentType: payload.contentType },
		},
		async (db) => {
			const added = await db.query(
				`INSERT INTO ${table(db)}(id,tenant_id,endpoint_id,region,payload_json,status) VALUES($1,$2,$3,$4,$5::jsonb,'reserved') ON CONFLICT(id) DO NOTHING RETURNING id`,
				[b.eventId, b.tenantId, b.endpointId, b.region, canonicalNrj8nJson(payload)],
			);
			const row = await find(db, b.tenantId, b.eventId, true);
			if (
				!row ||
				hash(row.payload_json.binding) !== hash(b) ||
				!bindingMatches(profile, row.payload_json.binding) ||
				row.payload_json.contentType !== payload.contentType
			)
				throw new EdgeWebhookResponderError(
					409,
					'EDGE_EVENT_IDENTITY_CONFLICT',
					'Webhook event identity conflicts with prior verified delivery.',
				);
			return { id: row.id, status: row.status, eventDeduplicated: added.rowCount === 0 };
		},
	);
}
function identity(row: EdgeRow): PublishIdentity {
	return {
		messageId: row.id,
		binding: row.payload_json.binding,
		envelopeDigest: row.payload_json.envelopeDigest,
	};
}
async function markAttempt(db: SqlQueryExecutor, row: EdgeRow, leaseId: string) {
	const changed = await db.query(
		`UPDATE ${table(db)} SET publish_started_at=COALESCE(publish_started_at,clock_timestamp()) WHERE tenant_id=$1 AND id=$2
	AND status='reserved' AND lease_id=$3 AND lease_until>clock_timestamp() RETURNING id`,
		[row.tenant_id, row.id, leaseId],
	);
	if (changed.rowCount !== 1)
		throw new EdgeWebhookResponderError(409, 'EDGE_LEASE_LOST', 'Regional publish lease expired.');
}
async function release(db: SqlQueryExecutor, row: EdgeRow, leaseId: string) {
	await db.query(
		`UPDATE ${table(db)} SET lease_id=NULL,lease_until=NULL,next_attempt_at=clock_timestamp()+interval '1 second' WHERE tenant_id=$1 AND id=$2 AND status='reserved' AND lease_id=$3`,
		[row.tenant_id, row.id, leaseId],
	);
}
async function acceptReceipt(db: SqlQueryExecutor, row: EdgeRow, leaseId: string, receipt: Ack) {
	const stored = await db.query<EdgeRow>(
		`UPDATE ${table(db)} SET status='accepted_202',receipt_json=$4::jsonb,accepted_at=clock_timestamp(),
		version=version+1,lease_id=NULL,lease_until=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND status='reserved' AND lease_id=$3 AND lease_until>clock_timestamp() RETURNING *`,
		[row.tenant_id, row.id, leaseId, canonicalNrj8nJson(receipt)],
	);
	if (!stored.rows[0])
		throw new EdgeWebhookResponderError(
			409,
			'EDGE_LEASE_LOST',
			'Regional receipt settlement lease expired.',
		);
	return stored.rows[0];
}
/** Edge receipt protocol: no 202 before a verified actual persisted regional
 * queue receipt. Durable encrypted reserve rows support ambiguous failures. */
export class EdgeWebhookResponderService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: EdgeIngressAuthority,
		private readonly gateway: RegionalJetStreamGateway | null,
	) {}
	async create(raw: unknown, request: EdgeIngressRequest) {
		const started = performance.now(),
			{ endpointId } = CreateEdgeWebhookResponderSchema.parse(raw),
			profile = await this.authority.resolveEndpoint(endpointId);
		if (!profile || profile.endpointId !== endpointId) throw denied();
		let verified: ReturnType<typeof verifySignedWebhook>;
		try {
			verified = verifySignedWebhook(profile, request);
		} catch {
			throw new EdgeWebhookResponderError(
				403,
				'EDGE_SIGNATURE_INVALID',
				'Webhook signature or provider scope invalid.',
			);
		}
		if (verified.kind === 'challenge') return { statusCode: 200, challenge: verified.challenge };
		const eventId = edgeEventId(profile, verified.providerEventId),
			binding: EdgeBinding = {
				tenantId: profile.tenantId,
				endpointId,
				provider: profile.provider,
				region: profile.region,
				stream: profile.stream,
				subject: profile.subject,
				workflowId: profile.workflowId,
				eventId,
				bodyDigest: verified.bodyDigest,
				contentType: verified.contentType,
			};
		const previous = await find(this.db, profile.tenantId, eventId);
		let deduplicated = !!previous;
		if (previous) {
			if (
				hash(previous.payload_json.binding) !== hash(binding) ||
				previous.payload_json.contentType !== verified.contentType
			)
				throw new EdgeWebhookResponderError(
					409,
					'EDGE_EVENT_IDENTITY_CONFLICT',
					'Webhook event identity conflicts with prior verified delivery.',
				);
		} else {
			const key = await this.authority.activeKey(profile.tenantId, endpointId);
			if (!key)
				throw new EdgeWebhookResponderError(
					503,
					'EDGE_VAULT_UNAVAILABLE',
					'Regional encryption key unavailable.',
				);
			const envelope = sealEdgePayload(request.rawBody, binding, key),
				payload: EdgeWebhookResponderPayload = {
					binding,
					contentType: verified.contentType,
					envelope,
					envelopeDigest: envelopeDigest(envelope),
				};
			const reserved = await reserve(this.coordinator, profile, payload);
			deduplicated = reserved.deduplicated || reserved.result.eventDeduplicated;
		}
		const row = await this.publishOne(profile.tenantId, eventId);
		const ackLatencyMs = Math.max(0, performance.now() - started);
		if (!row || !row.receipt_json || row.status === 'reserved')
			return { statusCode: 503, retryAfterSeconds: 1, eventId, ackLatencyMs };
		return { statusCode: 202, eventId, deduplicated, ackLatencyMs };
	}
	private async publishOne(tenantId: string, id: string) {
		const existing = await find(this.db, tenantId, id);
		if (!existing || existing.status !== 'reserved' || !this.gateway) return existing;
		const leaseId = randomUUID(),
			lease = await this.db.query<EdgeRow>(
				`UPDATE ${table(this.db)} SET lease_id=$3,lease_until=clock_timestamp()+interval '30 seconds'
			WHERE tenant_id=$1 AND id=$2 AND status='reserved' AND next_attempt_at<=clock_timestamp() AND (lease_until IS NULL OR lease_until<=clock_timestamp()) RETURNING *`,
				[tenantId, id, leaseId],
			);
		const row = lease.rows[0];
		if (!row) return await find(this.db, tenantId, id);
		const binding = row.payload_json.binding,
			request = identity(row);
		try {
			const current = await this.authority.resolveEndpoint(binding.endpointId);
			if (!current || !bindingMatches(current, binding)) throw denied();
			const lookup = await this.gateway.lookup(request);
			let receipt: RegionalPublishReceipt;
			if (lookup.state === 'found') receipt = lookup.receipt;
			else if (lookup.state === 'absent') {
				await markAttempt(this.db, row, leaseId);
				receipt = await this.gateway.publish(
					request,
					row.payload_json.envelope,
					row.payload_json.contentType,
				);
			} else {
				await release(this.db, row, leaseId);
				return row;
			}
			return await acceptReceipt(this.db, row, leaseId, verifyRegionalReceipt(request, receipt));
		} catch {
			await release(this.db, row, leaseId);
			return await find(this.db, tenantId, id);
		}
	}
	async retry(p: Principal, id: string) {
		workerScope(p);
		const row = await find(this.db, p.tenantId, Hex.parse(id));
		if (!row || !(await this.authority.authorize(p, row.payload_json.binding, 'retry')))
			throw denied();
		const result = await this.publishOne(p.tenantId, row.id);
		return { eventId: row.id, status: result?.status ?? 'reserved' };
	}
	async drainPending(p: Principal, region: string, limit = 10) {
		workerScope(p);
		Ref.parse(region);
		z.number().int().min(1).max(50).parse(limit);
		const rows = (
			await this.db.query<EdgeRow>(
				`SELECT * FROM ${table(this.db)} WHERE tenant_id=$1 AND region=$2 AND status='reserved'
			AND next_attempt_at<=clock_timestamp() AND (lease_until IS NULL OR lease_until<=clock_timestamp()) ORDER BY created_at,id LIMIT $3`,
				[p.tenantId, region, limit],
			)
		).rows;
		const results: Array<{ eventId: string; status: Status }> = [];
		for (const row of rows) {
			if (!(await this.authority.authorize(p, row.payload_json.binding, 'retry'))) continue;
			const current = await this.publishOne(p.tenantId, row.id);
			results.push({ eventId: row.id, status: current?.status ?? 'reserved' });
		}
		return results;
	}
	async getById(p: Principal, id: string) {
		workerScope(p);
		const row = await find(this.db, p.tenantId, Hex.parse(id));
		if (!row || !(await this.authority.authorize(p, row.payload_json.binding, 'read'))) return null;
		return {
			eventId: row.id,
			status: row.status,
			version: row.version,
			provider: row.payload_json.binding.provider,
			bodyDigest: row.payload_json.binding.bodyDigest,
			region: row.region,
			receipt: row.receipt_json,
			dispatchReceipt: row.dispatch_receipt_json,
		};
	}
	async readPayloadForWorker(p: Principal, id: string) {
		workerScope(p);
		const row = await find(this.db, p.tenantId, Hex.parse(id));
		if (
			!row ||
			row.status !== 'accepted_202' ||
			!row.receipt_json ||
			!(await this.authority.authorize(p, row.payload_json.binding, 'consume'))
		)
			throw denied();
		const binding = row.payload_json.binding;
		verifyRegionalReceipt(identity(row), row.receipt_json);
		const current = await this.authority.resolveEndpoint(binding.endpointId);
		if (!current || !bindingMatches(current, binding)) throw denied();
		const key = await this.authority.resolveKey(
			p.tenantId,
			binding.endpointId,
			row.payload_json.envelope.keyId,
		);
		if (!key)
			throw new EdgeWebhookResponderError(
				503,
				'EDGE_VAULT_UNAVAILABLE',
				'Regional payload key unavailable.',
			);
		return {
			body: openEdgePayload(row.payload_json.envelope, binding, key),
			contentType: row.payload_json.contentType,
			binding,
		};
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		workerScope(p);
		const input = UpdateEdgeWebhookResponderSchema.parse(raw),
			visible = await find(this.db, p.tenantId, Hex.parse(id));
		if (
			!visible ||
			!visible.receipt_json ||
			!(await this.authority.authorize(p, visible.payload_json.binding, 'dispatch_receipt'))
		)
			throw denied();
		const b = visible.payload_json.binding,
			regional = visible.receipt_json,
			receipt = DispatchReceiptSchema.parse(
				await this.authority.readDispatchReceipt(p, b, input.receiptId),
			);
		if (
			receipt.tenantId !== b.tenantId ||
			receipt.eventId !== b.eventId ||
			receipt.workflowId !== b.workflowId ||
			receipt.region !== b.region ||
			receipt.stream !== b.stream ||
			receipt.sequence !== regional.sequence ||
			receipt.bodyDigest !== b.bodyDigest ||
			receipt.receiptId !== input.receiptId
		)
			throw new EdgeWebhookResponderError(
				409,
				'EDGE_DISPATCH_RECEIPT_INVALID',
				'Durable downstream receipt scope mismatched.',
			);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f75.dispatch-receipt',
				idempotencyKey: key,
				request: { id, receiptDigest: hash(receipt) },
			},
			async (db) => {
				const row = await find(db, p.tenantId, id, true);
				if (!row || row.status === 'reserved')
					throw new EdgeWebhookResponderError(
						409,
						'EDGE_DISPATCH_STATE_CHANGED',
						'Queue receipt missing.',
					);
				if (row.status === 'dispatched') {
					if (hash(row.dispatch_receipt_json) !== hash(receipt))
						throw new EdgeWebhookResponderError(
							409,
							'EDGE_DISPATCH_RECEIPT_INVALID',
							'Dispatch receipt already settled differently.',
						);
					return { eventId: id, status: 'dispatched', executionId: receipt.executionId };
				}
				await db.query(
					`UPDATE ${table(db)} SET status='dispatched',dispatch_receipt_json=$3::jsonb,version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, canonicalNrj8nJson(receipt)],
				);
				return { eventId: id, status: 'dispatched', executionId: receipt.executionId };
			},
		);
	}
	async delete(_p: Principal, _id: string): Promise<boolean> {
		throw new EdgeWebhookResponderError(
			409,
			'EDGE_HISTORY_IMMUTABLE',
			'Verified ingress history cannot be deleted.',
		);
	}
}
export {
	verifySignedWebhook,
	edgeEventId,
	sealEdgePayload,
	openEdgePayload,
	envelopeDigest,
	verifyRegionalReceipt,
} from './r03-f75-signed-ingress';
export type {
	EdgeEndpointProfile,
	EdgeIngressRequest,
	EdgeEncryptionKey,
	EdgeBinding,
	EdgeEnvelope,
	RegionalPublishReceipt,
} from './r03-f75-signed-ingress';
