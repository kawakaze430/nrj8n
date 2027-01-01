import { z } from 'zod';
import { constantTimeEqualUtf8 } from '../../security/nrj8n-auth-guard';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	type Nrj8nJson,
	PostgresNrj8nOutbox,
} from '../db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	hmacSha256Hex,
	type SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../shared/resilience-and-crypto';

export const CLOUD_EVENTS_DELIVERY_TOPIC = 'nrj8n.cloudevents.publish';

export const CreateCloudEventPublishSchema = z.strictObject({
	eventType: z
		.string()
		.trim()
		.min(3)
		.max(200)
		.regex(/^[A-Za-z0-9_.-]+$/),
	source: z.string().trim().min(1).max(256),
	subject: z.string().trim().min(1).max(256),
	targetChannel: z
		.enum(['internal-bus', 'webhook', 'grpc-stream', 'dead-letter'])
		.default('internal-bus'),
	maxDeliveryAttempts: z.number().int().min(1).max(20).default(5),
	data: z.record(z.string(), z.unknown()),
});

export const UpdateCloudEventSchema = z.strictObject({
	version: z.number().int().min(1),
	status: z.enum(['queued', 'published', 'delivered', 'retrying', 'dead_lettered', 'acknowledged']),
	deliveryAttempt: z.number().int().min(0).optional(),
});

export type CreateCloudEventInput = z.input<typeof CreateCloudEventPublishSchema>;

export interface CloudEventsBusPayload {
	readonly targetChannel: 'internal-bus' | 'webhook' | 'grpc-stream' | 'dead-letter';
	readonly envelope: CloudEventEnvelope<Record<string, unknown>>;
	readonly hmacSignatureHex: string;
	readonly requestDigestSha256: string;
	readonly maxDeliveryAttempts: number;
	readonly deliveryAttempts: number;
	readonly degradedFallbackUsed: boolean;
}

export class CloudEventsBusError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CloudEventsBusError';
	}
}

type Principal = { tenantId: string; actorId: string };
type BusRow = FeatureStateRow<CloudEventsBusPayload>;
type BusTransport = (
	envelope: CloudEventEnvelope<Record<string, unknown>>,
	signatureHex: string,
	context: {
		tenantId: string;
		jobId: string;
		targetChannel: CloudEventsBusPayload['targetChannel'];
		attempt: number;
	},
) => Promise<void>;

function requireSecret(secret: string): void {
	if (!secret || Buffer.byteLength(secret, 'utf8') < 32) {
		throw new Error('NRJ8N CloudEvents signing secret must be at least 32 bytes.');
	}
}

function normalizeInput(rawInput: CreateCloudEventInput) {
	const input = CreateCloudEventPublishSchema.parse(rawInput);
	let canonical: string;
	try {
		canonical = canonicalNrj8nJson(input.data);
	} catch {
		throw new CloudEventsBusError(400, 'INVALID_EVENT_DATA', 'Event payload must be finite JSON.');
	}
	if (Buffer.byteLength(canonical, 'utf8') > 1_048_576) {
		throw new CloudEventsBusError(400, 'EVENT_TOO_LARGE', 'Event data exceeds 1 MiB.');
	}
	return { ...input, data: JSON.parse(canonical) as Record<string, unknown> };
}

function validateScope(principal: Principal, key: string): void {
	if (!principal.tenantId.trim() || !principal.actorId.trim() || !key.trim() || key.length > 256) {
		throw new CloudEventsBusError(
			400,
			'INVALID_EVENT_SCOPE',
			'A valid tenant, actor and idempotency key are required.',
		);
	}
}

export class CloudEventsBusService {
	private readonly repo: PostgresFeatureStateRepository<CloudEventsBusPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly signingSecret: string;

	constructor(params: {
		repo: PostgresFeatureStateRepository<CloudEventsBusPayload>;
		ledger: PostgresUsageLedgerRepository;
		signingSecret: string;
		/** Legacy construction options do not publish before durable persistence. */
		circuitBreaker?: SlidingWindowCircuitBreaker;
		transportPublishFn?: (
			envelope: CloudEventEnvelope<Record<string, unknown>>,
			signatureHex: string,
		) => Promise<void>;
	}) {
		requireSecret(params.signingSecret);
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.signingSecret = params.signingSecret;
	}

	signEnvelope(envelope: CloudEventEnvelope<Record<string, unknown>>): string {
		return hmacSha256Hex(canonicalNrj8nJson(envelope), this.signingSecret);
	}

	verifyEnvelopeSignature(
		envelope: CloudEventEnvelope<Record<string, unknown>>,
		signatureHex: string,
	): boolean {
		if (!/^[a-f0-9]{64}$/.test(signatureHex)) return false;
		try {
			return constantTimeEqualUtf8(this.signEnvelope(envelope), signatureHex);
		} catch {
			return false;
		}
	}

	private replay(record: BusRow, digest: string) {
		if (record.payload.requestDigestSha256 !== digest) {
			throw new CloudEventsBusError(
				409,
				'IDEMPOTENCY_PAYLOAD_CONFLICT',
				'The key already identifies another event.',
			);
		}
		return {
			record,
			deduplicated: true,
			degradedFallbackUsed: record.payload.degradedFallbackUsed,
		};
	}

	async create(principal: Principal, idempotencyKey: string, rawInput: CreateCloudEventInput) {
		const startedAt = Date.now();
		validateScope(principal, idempotencyKey);
		const input = normalizeInput(rawInput);
		const requestDigestSha256 = hmacSha256Hex(
			canonicalNrj8nJson([principal.tenantId, principal.actorId, input]),
			this.signingSecret,
		);
		const existing = await this.repo.findByIdempotencyKey(principal.tenantId, idempotencyKey);
		if (existing) return this.replay(existing, requestDigestSha256);
		const envelope = buildCloudEventEnvelope({
			type: input.eventType,
			source: input.source,
			subject: input.subject,
			tenantId: principal.tenantId,
			data: input.data,
		});
		const hmacSignatureHex = this.signEnvelope(envelope);
		const payload: CloudEventsBusPayload = {
			targetChannel: input.targetChannel,
			envelope,
			hmacSignatureHex,
			requestDigestSha256,
			maxDeliveryAttempts: input.maxDeliveryAttempts,
			deliveryAttempts: 0,
			degradedFallbackUsed: true,
		};
		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: input.targetChannel === 'dead-letter' ? 'dead_lettered' : 'queued',
			payload,
			auditChecksum: sha256Canonical({
				tenantId: principal.tenantId,
				idempotencyKey,
				eventId: envelope.id,
				hmacSignatureHex,
				requestDigestSha256,
			}),
		});
		if (deduplicated) return this.replay(record, requestDigestSha256);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F02',
			entityId: record.id,
			action: 'enqueue',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});
		return { record, deduplicated: false, degradedFallbackUsed: true };
	}

	async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}

	/** Delivery transitions require an actual leased worker result; this operation only acknowledges delivery. */
	async update(principal: Principal, id: string, rawInput: z.input<typeof UpdateCloudEventSchema>) {
		const startedAt = Date.now();
		const input = UpdateCloudEventSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;
		if (
			existing.status !== 'delivered' ||
			input.status !== 'acknowledged' ||
			(input.deliveryAttempt !== undefined &&
				input.deliveryAttempt !== existing.payload.deliveryAttempts)
		) {
			throw new CloudEventsBusError(
				409,
				'DELIVERY_LEASE_REQUIRED',
				'Only a delivered event may be acknowledged directly.',
			);
		}
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: 'acknowledged',
			payload: existing.payload,
			auditChecksum: sha256Canonical({
				id,
				eventId: existing.payload.envelope.id,
				signature: existing.payload.hmacSignatureHex,
				status: 'acknowledged',
				version: input.version + 1,
			}),
		});
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F02',
			entityId: id,
			action: 'acknowledge',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});
		return updated;
	}

	async remove(principal: Principal, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return false;
		if (!['acknowledged', 'dead_lettered'].includes(existing.status)) {
			throw new CloudEventsBusError(
				409,
				'EVENT_DELIVERY_PENDING',
				'Pending delivery cannot be deleted.',
			);
		}
		const deleted = await this.repo.deleteVersioned(principal.tenantId, id, existing.version);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F02',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}

export async function publishCloudEventTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: Principal,
	idempotencyKey: string,
	rawInput: CreateCloudEventInput,
	signingSecret: string,
) {
	requireSecret(signingSecret);
	validateScope(principal, idempotencyKey);
	const input = normalizeInput(rawInput);
	const requestDigest = hmacSha256Hex(canonicalNrj8nJson(input), signingSecret);
	return await coordinator.execute(
		{
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			operation: 'nrj8n.cloudevents.publish',
			idempotencyKey,
			request: { requestDigest },
		},
		async (db) => {
			const service = new CloudEventsBusService({
				repo: new PostgresFeatureStateRepository<CloudEventsBusPayload>(
					db,
					'nrj8n_core_f02_state_f02',
				),
				ledger: new PostgresUsageLedgerRepository(db),
				signingSecret,
			});
			const created = await service.create(principal, idempotencyKey, input);
			if (created.record.status === 'queued') {
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: principal.tenantId,
					eventKey: `cloudevent:${created.record.id}`,
					topic: CLOUD_EVENTS_DELIVERY_TOPIC,
					payload: { jobId: created.record.id, eventId: created.record.payload.envelope.id },
				});
			}
			return {
				jobId: created.record.id,
				eventId: created.record.payload.envelope.id,
				status: created.record.status,
				version: created.record.version,
			};
		},
	);
}

/** Only the F02 topic is leased; unrelated feature intents remain available. */
export async function claimCloudEventsDeliveryBatch(
	db: SqlQueryExecutor,
	tenantId: string,
	limit = 10,
	leaseSeconds = 30,
) {
	return await new PostgresNrj8nOutbox(db).claim(
		tenantId,
		limit,
		leaseSeconds,
		CLOUD_EVENTS_DELIVERY_TOPIC,
	);
}

type DeliveryLease = { outboxId: string; jobId: string; leaseId: string };
type DeliveryOutcome = 'delivered' | 'retry';

/** Scope and lock the actual outbox lease, then commit event state, audit and lease outcome together. */
export async function recordCloudEventDelivery(
	coordinator: Nrj8nMutationCoordinator,
	principal: Principal,
	lease: DeliveryLease,
	outcome: DeliveryOutcome,
	retryDelaySeconds = 1,
) {
	if (
		(outcome !== 'delivered' && outcome !== 'retry') ||
		!Number.isSafeInteger(retryDelaySeconds) ||
		retryDelaySeconds < 1 ||
		retryDelaySeconds > 3600
	) {
		throw new CloudEventsBusError(400, 'INVALID_DELIVERY_OUTCOME', 'Invalid delivery outcome.');
	}
	const key = sha256Canonical({ outboxId: lease.outboxId, leaseId: lease.leaseId });
	return await coordinator.execute(
		{
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			operation: 'nrj8n.cloudevents.delivery',
			idempotencyKey: key,
			request: { ...lease, outcome, retryDelaySeconds },
		},
		async (db) => {
			const startedAt = Date.now();
			const table = qualifyNrj8nTable(db, 'nrj8n_mutation_outbox');
			const owned = await db.query<{ attempts: number }>(
				`SELECT attempts FROM ${table}
				 WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4
				 AND payload_json->>'jobId'=$5 AND delivered_at IS NULL
				 AND lease_until > clock_timestamp() FOR UPDATE`,
				[
					principal.tenantId,
					lease.outboxId,
					lease.leaseId,
					CLOUD_EVENTS_DELIVERY_TOPIC,
					lease.jobId,
				],
			);
			const claim = owned.rows[0];
			if (!claim || !Number.isSafeInteger(claim.attempts)) {
				throw new CloudEventsBusError(
					409,
					'DELIVERY_LEASE_LOST',
					'Delivery lease is not active for this job and tenant.',
				);
			}
			const repo = new PostgresFeatureStateRepository<CloudEventsBusPayload>(
				db,
				'nrj8n_core_f02_state_f02',
			);
			const record = await repo.findById(principal.tenantId, lease.jobId);
			if (
				!record ||
				!['queued', 'retrying'].includes(record.status) ||
				claim.attempts <= record.payload.deliveryAttempts
			) {
				throw new CloudEventsBusError(
					409,
					'DELIVERY_STATE_CONFLICT',
					'Delivery state is no longer current.',
				);
			}
			const status =
				outcome === 'delivered'
					? 'delivered'
					: claim.attempts >= record.payload.maxDeliveryAttempts
						? 'dead_lettered'
						: 'retrying';
			const outbox = new PostgresNrj8nOutbox(db);
			const leaseUpdated =
				status === 'retrying'
					? await outbox.retry(principal.tenantId, lease.outboxId, lease.leaseId, retryDelaySeconds)
					: await outbox.complete(principal.tenantId, lease.outboxId, lease.leaseId);
			if (!leaseUpdated)
				throw new CloudEventsBusError(409, 'DELIVERY_LEASE_LOST', 'Delivery lease expired.');
			const updated = await repo.updateWithOptimisticLock({
				tenantId: principal.tenantId,
				id: record.id,
				expectedVersion: record.version,
				status,
				payload: {
					...record.payload,
					deliveryAttempts: claim.attempts,
					degradedFallbackUsed: status !== 'delivered',
				},
				auditChecksum: sha256Canonical({
					id: record.id,
					eventId: record.payload.envelope.id,
					signature: record.payload.hmacSignatureHex,
					status,
					attempts: claim.attempts,
					version: record.version + 1,
				}),
			});
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F02',
				entityId: record.id,
				action: status,
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
			return { jobId: updated.id, status, deliveryAttempts: claim.attempts };
		},
	);
}

/**
 * At-least-once dispatcher. The caller supplies a real trusted transport and a
 * non-transactional query executor. The provider must deduplicate on envelope.id.
 */
export async function dispatchCloudEventsBatch(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: Principal,
	signingSecret: string,
	transport: BusTransport,
	limit = 10,
	leaseSeconds = 30,
) {
	requireSecret(signingSecret);
	const claims = await claimCloudEventsDeliveryBatch(db, principal.tenantId, limit, leaseSeconds);
	const repo = new PostgresFeatureStateRepository<CloudEventsBusPayload>(
		db,
		'nrj8n_core_f02_state_f02',
	);
	const service = new CloudEventsBusService({
		repo,
		ledger: new PostgresUsageLedgerRepository(db),
		signingSecret,
	});
	const outcomes = [];
	for (const claim of claims) {
		const data = claim.payload;
		if (
			!data ||
			typeof data !== 'object' ||
			Array.isArray(data) ||
			typeof data.jobId !== 'string'
		) {
			throw new CloudEventsBusError(
				409,
				'INVALID_DISPATCH_INTENT',
				'Outbox job identity is invalid.',
			);
		}
		const record = await repo.findById(principal.tenantId, data.jobId);
		if (
			!record ||
			!['queued', 'retrying'].includes(record.status) ||
			claim.attempts <= record.payload.deliveryAttempts ||
			record.payload.envelope.tenantid !== principal.tenantId ||
			data.eventId !== record.payload.envelope.id ||
			!service.verifyEnvelopeSignature(record.payload.envelope, record.payload.hmacSignatureHex)
		) {
			throw new CloudEventsBusError(
				409,
				'INVALID_DISPATCH_INTENT',
				'Stored event integrity or scope failed.',
			);
		}
		let outcome: DeliveryOutcome = 'retry';
		if (claim.attempts <= record.payload.maxDeliveryAttempts) {
			try {
				await transport(record.payload.envelope, record.payload.hmacSignatureHex, {
					tenantId: principal.tenantId,
					jobId: record.id,
					targetChannel: record.payload.targetChannel,
					attempt: claim.attempts,
				});
				outcome = 'delivered';
			} catch {
				// Delivery is retried through the durable lease, never marked successful here.
			}
		}
		outcomes.push(
			await recordCloudEventDelivery(
				coordinator,
				principal,
				{ outboxId: claim.id, jobId: record.id, leaseId: claim.leaseId },
				outcome,
				Math.min(3600, 2 ** Math.min(claim.attempts, 10)),
			),
		);
	}
	return outcomes;
}
