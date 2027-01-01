import { randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresTenantRateLimiter,
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch12FeatureRepository } from '../db/batch12-postgres-repository';

export const DLQ_TRIAGE_EVENT_TYPE =
	'com.kestrel.r03.real_time_dead_letter_queue_bulk_error_triage.v1';
export const DLQ_REPLAY_TOPIC = 'nrj8n.dlq.replay';

export interface DlqPrincipal {
	tenantId: string;
	actorId: string;
}

export class DlqTriageError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'DlqTriageError';
	}
}

const Reference = z
	.string()
	.min(1)
	.max(255)
	.regex(/^[A-Za-z0-9_.:-]+$/);
const Checksum = z.string().regex(/^[a-f0-9]{64}$/);
const ErrorCategory = z.enum([
	'upstream_5xx',
	'auth_expired',
	'schema_mismatch',
	'timeout',
	'rate_limited',
]);
export const CreateDlqBucketSchema = z
	.object({
		workflowId: Reference,
		eventId: Reference,
		errorCode: z
			.string()
			.min(2)
			.max(64)
			.regex(/^[A-Za-z0-9_.:-]+$/),
		rootCauseCategory: ErrorCategory,
		// Opaque immutable reference to a trusted failed execution. Never a raw payload.
		payloadRef: Reference,
		payloadChecksum: Checksum,
	})
	.strict();

const PatchReference = z.object({ ref: Reference, checksum: Checksum }).strict();
export const DlqReplayPreviewSchema = z
	.object({
		version: z.number().int().positive(),
		replayRps: z.number().int().min(1).max(1000),
		batchLimit: z.number().int().min(1).max(10_000).optional(),
		patch: PatchReference.optional(),
	})
	.strict();

export const UpdateDlqBucketSchema = z.discriminatedUnion('action', [
	DlqReplayPreviewSchema.extend({
		action: z.literal('patch_and_bulk_replay'),
		planDigest: Checksum,
	}).strict(),
	z
		.object({
			action: z.enum(['quarantine', 'release_quarantine', 'resolve']),
			version: z.number().int().positive(),
		})
		.strict(),
]);
export type CreateDlqBucketInput = z.infer<typeof CreateDlqBucketSchema>;
export type UpdateDlqBucketInput = z.infer<typeof UpdateDlqBucketSchema>;
type PreviewInput = z.infer<typeof DlqReplayPreviewSchema>;

export interface DlqTriagePayload {
	workflowId: string;
	errorCode: string;
	rootCauseCategory: z.infer<typeof ErrorCategory>;
	errorSignatureSha256: string;
	failedEventCount: number;
	replayedEventCount: number;
	pendingEventCount: number;
	/** This store does not implement destructive drop; external ingestion loss is unmeasured. */
	droppedCount: 0;
	replayRps: number;
	estimatedReplaySeconds: number;
	bucketStatus: 'open' | 'replay_pending' | 'replayed' | 'quarantined' | 'resolved';
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

type BucketRow = FeatureStateRow<DlqTriagePayload>;
interface EventRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	bucket_id: string;
	workflow_id: string;
	event_id: string;
	payload_ref: string;
	payload_checksum: string;
	state: 'captured' | 'queued' | 'replayed';
	plan_digest: string | null;
	patch_ref: string | null;
	patch_checksum: string | null;
	attempts: number;
	receipt_checksum: string | null;
}

export type DlqAuthorizer = (
	principal: DlqPrincipal,
	workflowId: string,
	action: 'capture' | 'preview' | 'replay' | 'quarantine' | 'release_quarantine' | 'resolve',
	reference?: { ref: string; checksum: string; eventId?: string },
) => Promise<boolean>;

function validatePrincipal(principal: DlqPrincipal) {
	for (const value of [principal.tenantId, principal.actorId]) {
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			Buffer.byteLength(value, 'utf8') > 255 ||
			value.includes('\0')
		) {
			throw new DlqTriageError(400, 'INVALID_SCOPE', 'Invalid authenticated DLQ scope.');
		}
	}
}

function bucketRepo(db: SqlQueryExecutor) {
	return new PostgresBatch12FeatureRepository<DlqTriagePayload>(db, 'nrj8n_dlq_error_triage_f57');
}

function eventTable(db: SqlQueryExecutor) {
	return qualifyNrj8nTable(db, 'nrj8n_dlq_events_f57');
}

async function lockBucket(db: SqlQueryExecutor, tenantId: string, id: string) {
	const table = qualifyNrj8nTable(db, 'nrj8n_dlq_error_triage_f57');
	const result = await db.query(`SELECT id FROM ${table} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, [
		tenantId,
		id,
	]);
	if (result.rowCount !== 1)
		throw new DlqTriageError(404, 'DLQ_BUCKET_NOT_FOUND', 'DLQ bucket not found.');
	const row = await bucketRepo(db).findById(tenantId, id);
	if (!row) throw new DlqTriageError(404, 'DLQ_BUCKET_NOT_FOUND', 'DLQ bucket not found.');
	return row;
}

function makeEvent(tenantId: string, bucket: Omit<DlqTriagePayload, 'cloudEvent'>, action: string) {
	return buildCloudEventEnvelope({
		type: DLQ_TRIAGE_EVENT_TYPE,
		source: '/kestrel/core/dlq',
		subject: bucket.errorSignatureSha256,
		tenantId,
		data: {
			workflowId: bucket.workflowId,
			action,
			bucketStatus: bucket.bucketStatus,
			failedEventCount: bucket.failedEventCount,
			replayedEventCount: bucket.replayedEventCount,
			pendingEventCount: bucket.pendingEventCount,
			replayRps: bucket.replayRps,
		},
	});
}

async function saveBucket(
	db: SqlQueryExecutor,
	row: BucketRow,
	data: Omit<DlqTriagePayload, 'cloudEvent'>,
	actor: string,
	action: string,
) {
	const payload: DlqTriagePayload = { ...data, cloudEvent: makeEvent(row.tenantId, data, action) };
	const updated = await bucketRepo(db).updateWithOptimisticLock({
		tenantId: row.tenantId,
		id: row.id,
		expectedVersion: row.version,
		payload,
	});
	if (!updated) throw new DlqTriageError(409, 'DLQ_BUCKET_CHANGED', 'DLQ bucket changed.');
	await new PostgresUsageLedgerRepository(db).append({
		tenantId: row.tenantId,
		actorId: actor,
		featureId: 'R03-F57',
		entityId: row.id,
		action,
		latencyMs: 0,
	});
	return updated;
}

/** One real failed-execution identity per row. Upstream capture must be authorized
 * against the real execution store; a caller-supplied aggregate is never accepted. */
export async function captureDlqFailureTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: DlqPrincipal,
	raw: CreateDlqBucketInput,
	authorize: DlqAuthorizer,
) {
	validatePrincipal(principal);
	const input = CreateDlqBucketSchema.parse(raw);
	if (
		!(await authorize(principal, input.workflowId, 'capture', {
			ref: input.payloadRef,
			checksum: input.payloadChecksum,
			eventId: input.eventId,
		}))
	) {
		throw new DlqTriageError(403, 'DLQ_CAPTURE_FORBIDDEN', 'Failed execution is not authorized.');
	}
	const key = sha256Canonical({ workflowId: input.workflowId, eventId: input.eventId });
	const signature = sha256Canonical({
		workflowId: input.workflowId,
		errorCode: input.errorCode,
		category: input.rootCauseCategory,
	});
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.dlq.capture',
			idempotencyKey: key,
			request: input,
		},
		async (db) => {
			const data: Omit<DlqTriagePayload, 'cloudEvent'> = {
				workflowId: input.workflowId,
				errorCode: input.errorCode,
				rootCauseCategory: input.rootCauseCategory,
				errorSignatureSha256: signature,
				failedEventCount: 0,
				replayedEventCount: 0,
				pendingEventCount: 0,
				droppedCount: 0,
				replayRps: 50,
				estimatedReplaySeconds: 0,
				bucketStatus: 'open',
				degradedFallbackUsed: false,
			};
			const initial = await bucketRepo(db).createIdempotent({
				tenantId: principal.tenantId,
				idempotencyKey: signature,
				createdBy: principal.actorId,
				payload: { ...data, cloudEvent: makeEvent(principal.tenantId, data, 'capture') },
			});
			const bucket = await lockBucket(db, principal.tenantId, initial.row.id);
			const table = eventTable(db);
			const inserted = await db.query<{ id: string }>(
				`INSERT INTO ${table} (id,tenant_id,bucket_id,workflow_id,event_id,payload_ref,payload_checksum,state)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'captured') ON CONFLICT (tenant_id,workflow_id,event_id) DO NOTHING RETURNING id`,
				[
					randomUUID(),
					principal.tenantId,
					bucket.id,
					input.workflowId,
					input.eventId,
					input.payloadRef,
					input.payloadChecksum,
				],
			);
			if (!inserted.rows[0]) {
				const prior = await db.query<EventRow>(
					`SELECT * FROM ${table} WHERE tenant_id=$1 AND workflow_id=$2 AND event_id=$3`,
					[principal.tenantId, input.workflowId, input.eventId],
				);
				const row = prior.rows[0];
				if (
					!row ||
					row.bucket_id !== bucket.id ||
					row.payload_ref !== input.payloadRef ||
					row.payload_checksum !== input.payloadChecksum
				) {
					throw new DlqTriageError(
						409,
						'DLQ_EVENT_IDENTITY_CONFLICT',
						'Failed execution identity was reused with different data.',
					);
				}
				return {
					bucketId: bucket.id,
					eventRowId: row.id,
					captured: false,
					version: bucket.version,
				};
			}
			const next = {
				...bucket.payload,
				failedEventCount: bucket.payload.failedEventCount + 1,
				pendingEventCount: bucket.payload.pendingEventCount + 1,
				estimatedReplaySeconds: Math.ceil(
					(bucket.payload.pendingEventCount + 1) / bucket.payload.replayRps,
				),
				bucketStatus:
					bucket.payload.bucketStatus === 'replayed' || bucket.payload.bucketStatus === 'resolved'
						? ('open' as const)
						: bucket.payload.bucketStatus,
			};
			const saved = await saveBucket(db, bucket, next, principal.actorId, 'capture');
			return {
				bucketId: saved.id,
				eventRowId: inserted.rows[0].id,
				captured: true,
				version: saved.version,
			};
		},
	);
}

async function buildPlan(
	db: SqlQueryExecutor,
	principal: DlqPrincipal,
	row: BucketRow,
	input: PreviewInput,
	authorize: DlqAuthorizer,
	action: 'preview' | 'replay',
) {
	if (
		row.tenantId !== principal.tenantId ||
		!(await authorize(principal, row.payload.workflowId, action, input.patch))
	) {
		throw new DlqTriageError(404, 'DLQ_BUCKET_NOT_FOUND', 'DLQ bucket not found.');
	}
	if (row.version !== input.version || row.payload.bucketStatus !== 'open') {
		throw new DlqTriageError(
			409,
			'DLQ_PLAN_STALE',
			'Capture or bucket state changed; generate a fresh preview.',
		);
	}
	const items = await db.query<{ id: string; event_id: string; payload_checksum: string }>(
		`SELECT id,event_id,payload_checksum FROM ${eventTable(db)} WHERE tenant_id=$1 AND bucket_id=$2 AND state='captured'
		 ORDER BY event_id,id LIMIT $3`,
		[row.tenantId, row.id, input.batchLimit ?? 10_000],
	);
	if (items.rows.length < 1 || items.rows.length > (input.batchLimit ?? 10_000)) {
		throw new DlqTriageError(
			409,
			'DLQ_PLAN_BOUNDS',
			'No captured events available for the bounded batch.',
		);
	}
	const planDigest = sha256Canonical({
		tenantId: principal.tenantId,
		bucketId: row.id,
		version: row.version,
		replayRps: input.replayRps,
		batchLimit: input.batchLimit ?? 10_000,
		patch: input.patch ?? null,
		events: items.rows.map(({ id, event_id, payload_checksum }) => [
			id,
			event_id,
			payload_checksum,
		]),
	});
	return {
		events: items.rows,
		planDigest,
		eventCount: items.rows.length,
		version: row.version,
		estimatedReplaySeconds: Math.ceil(items.rows.length / input.replayRps),
	};
}

export async function previewDlqReplay(
	db: SqlQueryExecutor,
	principal: DlqPrincipal,
	id: string,
	raw: PreviewInput,
	authorize: DlqAuthorizer,
) {
	validatePrincipal(principal);
	const row = await bucketRepo(db).findById(principal.tenantId, id);
	if (!row) throw new DlqTriageError(404, 'DLQ_BUCKET_NOT_FOUND', 'DLQ bucket not found.');
	const plan = await buildPlan(
		db,
		principal,
		row,
		DlqReplayPreviewSchema.parse(raw),
		authorize,
		'preview',
	);
	return {
		planDigest: plan.planDigest,
		eventCount: plan.eventCount,
		version: plan.version,
		estimatedReplaySeconds: plan.estimatedReplaySeconds,
	};
}

export async function queueDlqReplayTransaction(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: DlqPrincipal,
	id: string,
	key: string,
	raw: Extract<UpdateDlqBucketInput, { action: 'patch_and_bulk_replay' }>,
	authorize: DlqAuthorizer,
) {
	validatePrincipal(principal);
	const input = UpdateDlqBucketSchema.parse(raw);
	if (input.action !== 'patch_and_bulk_replay')
		throw new DlqTriageError(400, 'DLQ_INVALID_ACTION', 'Replay action required.');
	const current = await bucketRepo(db).findById(principal.tenantId, id);
	if (
		!current ||
		!(await authorize(principal, current.payload.workflowId, 'replay', input.patch))
	) {
		throw new DlqTriageError(404, 'DLQ_BUCKET_NOT_FOUND', 'DLQ bucket not found.');
	}
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.dlq.queue',
			idempotencyKey: key,
			request: {
				id,
				version: input.version,
				planDigest: input.planDigest,
				replayRps: input.replayRps,
				batchLimit: input.batchLimit ?? 10_000,
				patch: input.patch ?? null,
			},
		},
		async (transaction) => {
			const row = await lockBucket(transaction, principal.tenantId, id);
			const plan = await buildPlan(transaction, principal, row, input, authorize, 'replay');
			if (plan.planDigest !== input.planDigest)
				throw new DlqTriageError(
					409,
					'DLQ_PLAN_STALE',
					'Replay preview no longer matches stored failures.',
				);
			const table = eventTable(transaction);
			const outbox = new PostgresNrj8nOutbox(transaction);
			for (const event of plan.events) {
				const updated = await transaction.query(
					`UPDATE ${table} SET state='queued',plan_digest=$1,
				patch_ref=$2,patch_checksum=$3 WHERE tenant_id=$4 AND bucket_id=$5 AND id=$6 AND state='captured' RETURNING id`,
					[
						plan.planDigest,
						input.patch?.ref ?? null,
						input.patch?.checksum ?? null,
						row.tenantId,
						row.id,
						event.id,
					],
				);
				if (updated.rowCount !== 1)
					throw new DlqTriageError(409, 'DLQ_EVENT_CHANGED', 'DLQ event changed.');
				await outbox.enqueue({
					tenantId: row.tenantId,
					eventKey: `dlq:${event.id}:${plan.planDigest}`,
					topic: DLQ_REPLAY_TOPIC,
					payload: { bucketId: row.id, eventRowId: event.id, planDigest: plan.planDigest },
				});
			}
			const saved = await saveBucket(
				transaction,
				row,
				{
					...row.payload,
					bucketStatus: 'replay_pending',
					replayRps: input.replayRps,
					estimatedReplaySeconds: plan.estimatedReplaySeconds,
				},
				principal.actorId,
				'queue_replay',
			);
			return {
				bucketId: saved.id,
				queuedEventCount: plan.eventCount,
				replayedEventCount: saved.payload.replayedEventCount,
				version: saved.version,
			};
		},
	);
}

export async function changeDlqBucketTransaction(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: DlqPrincipal,
	id: string,
	key: string,
	raw: Extract<UpdateDlqBucketInput, { action: 'quarantine' | 'release_quarantine' | 'resolve' }>,
	authorize: DlqAuthorizer,
) {
	validatePrincipal(principal);
	const input = UpdateDlqBucketSchema.parse(raw);
	if (input.action === 'patch_and_bulk_replay')
		throw new DlqTriageError(400, 'DLQ_INVALID_ACTION', 'Status action required.');
	const current = await bucketRepo(db).findById(principal.tenantId, id);
	if (!current || !(await authorize(principal, current.payload.workflowId, input.action))) {
		throw new DlqTriageError(404, 'DLQ_BUCKET_NOT_FOUND', 'DLQ bucket not found.');
	}
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.dlq.change',
			idempotencyKey: key,
			request: { id, version: input.version, action: input.action },
		},
		async (transaction) => {
			const row = await lockBucket(transaction, principal.tenantId, id);
			if (
				!(await authorize(principal, row.payload.workflowId, input.action)) ||
				row.version !== input.version ||
				row.payload.bucketStatus === 'replay_pending' ||
				row.payload.bucketStatus === 'resolved' ||
				(input.action === 'resolve' && row.payload.pendingEventCount !== 0) ||
				(input.action === 'release_quarantine' && row.payload.bucketStatus !== 'quarantined')
			) {
				throw new DlqTriageError(
					409,
					'DLQ_STATUS_CONFLICT',
					'Bucket cannot change while unresolved or queued events remain.',
				);
			}
			const saved = await saveBucket(
				transaction,
				row,
				{
					...row.payload,
					bucketStatus:
						input.action === 'resolve'
							? 'resolved'
							: input.action === 'release_quarantine'
								? 'open'
								: 'quarantined',
				},
				principal.actorId,
				input.action,
			);
			return { bucketId: saved.id, status: saved.payload.bucketStatus, version: saved.version };
		},
	);
}

export interface DlqReplayRequest {
	tenantId: string;
	workflowId: string;
	eventId: string;
	payloadRef: string;
	payloadChecksum: string;
	patch?: { ref: string; checksum: string };
	operationId: string;
	signal: AbortSignal;
}

const ReplayReceiptSchema = z
	.object({
		acknowledged: z.literal(true),
		eventId: Reference,
		operationId: z.string().min(1).max(255),
		receiptId: Reference,
	})
	.strict();

/** Adapter MUST fetch/verify immutable referenced payload and patch checksums,
 * enforce current execution ACL and deduplicate by operationId at the actual provider. */
export type DlqReplayAdapter = (request: DlqReplayRequest) => Promise<unknown>;

async function callWithinReplayLease<T>(work: (signal: AbortSignal) => Promise<T>): Promise<T> {
	const controller = new AbortController();
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			work(controller.signal),
			new Promise<T>((_resolve, reject) => {
				timer = setTimeout(() => {
					controller.abort();
					reject(new Error('Replay adapter deadline exceeded.'));
				}, 20_000);
			}),
		]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

type Lease = {
	id: string;
	leaseId: string;
	bucketId: string;
	eventRowId: string;
	planDigest: string;
};

async function markOutcome(
	coordinator: Nrj8nMutationCoordinator,
	worker: DlqPrincipal,
	lease: Lease,
	receiptChecksum: string | null,
) {
	const key = sha256Canonical({ id: lease.id, leaseId: lease.leaseId });
	return await coordinator.execute(
		{
			...worker,
			operation: 'nrj8n.dlq.outcome',
			idempotencyKey: key,
			request: { ...lease, receiptChecksum },
		},
		async (db) => {
			const queue = qualifyNrj8nTable(db, 'nrj8n_mutation_outbox');
			const locked = await db.query(
				`SELECT id FROM ${queue}
			WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4 AND delivered_at IS NULL AND lease_until>clock_timestamp()
			AND payload_json->>'bucketId'=$5 AND payload_json->>'eventRowId'=$6 AND payload_json->>'planDigest'=$7 FOR UPDATE`,
				[
					worker.tenantId,
					lease.id,
					lease.leaseId,
					DLQ_REPLAY_TOPIC,
					lease.bucketId,
					lease.eventRowId,
					lease.planDigest,
				],
			);
			if (locked.rowCount !== 1)
				throw new DlqTriageError(409, 'DLQ_LEASE_LOST', 'Replay lease is no longer active.');
			const row = await lockBucket(db, worker.tenantId, lease.bucketId);
			const table = eventTable(db);
			const found = await db.query<EventRow>(
				`SELECT * FROM ${table} WHERE tenant_id=$1 AND bucket_id=$2 AND id=$3 AND plan_digest=$4 AND state='queued' FOR UPDATE`,
				[worker.tenantId, row.id, lease.eventRowId, lease.planDigest],
			);
			const event = found.rows[0];
			if (!event || row.payload.bucketStatus !== 'replay_pending')
				throw new DlqTriageError(409, 'DLQ_EVENT_CHANGED', 'Replay event changed.');
			const outbox = new PostgresNrj8nOutbox(db);
			if (receiptChecksum === null) {
				const retried = await outbox.retry(
					worker.tenantId,
					lease.id,
					lease.leaseId,
					Math.min(60, 2 ** Math.min(event.attempts, 6)),
				);
				if (!retried) throw new DlqTriageError(409, 'DLQ_LEASE_LOST', 'Replay lease expired.');
				await db.query(`UPDATE ${table} SET attempts=attempts+1 WHERE tenant_id=$1 AND id=$2`, [
					worker.tenantId,
					event.id,
				]);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: worker.tenantId,
					actorId: worker.actorId,
					featureId: 'R03-F57',
					entityId: row.id,
					action: 'replay_retry',
					latencyMs: 0,
				});
				return {
					eventId: event.event_id,
					status: 'retrying',
					replayedEventCount: row.payload.replayedEventCount,
				};
			}
			if (!(await outbox.complete(worker.tenantId, lease.id, lease.leaseId)))
				throw new DlqTriageError(409, 'DLQ_LEASE_LOST', 'Replay lease expired.');
			await db.query(
				`UPDATE ${table} SET state='replayed',attempts=attempts+1,receipt_checksum=$1 WHERE tenant_id=$2 AND id=$3`,
				[receiptChecksum, worker.tenantId, event.id],
			);
			const pending = row.payload.pendingEventCount - 1;
			const remaining = await db.query<{ active: boolean }>(
				`SELECT EXISTS(SELECT 1 FROM ${table} WHERE tenant_id=$1 AND bucket_id=$2 AND state='queued') AS active`,
				[worker.tenantId, row.id],
			);
			const saved = await saveBucket(
				db,
				row,
				{
					...row.payload,
					pendingEventCount: pending,
					replayedEventCount: row.payload.replayedEventCount + 1,
					estimatedReplaySeconds: Math.ceil(pending / row.payload.replayRps),
					bucketStatus:
						pending === 0 ? 'replayed' : remaining.rows[0]?.active ? 'replay_pending' : 'open',
				},
				worker.actorId,
				'replay_ack',
			);
			return {
				eventId: event.event_id,
				status: 'replayed',
				replayedEventCount: saved.payload.replayedEventCount,
			};
		},
	);
}

/** Distributed conservative per-bucket throttle, real receipt-based transition,
 * retry forever without dropping. At-least-once delivery; provider dedup required. */
export async function dispatchDlqReplay(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	worker: DlqPrincipal,
	authorize: DlqAuthorizer,
	replay: DlqReplayAdapter,
) {
	validatePrincipal(worker);
	const outbox = new PostgresNrj8nOutbox(db);
	const claims = await outbox.claim(worker.tenantId, 1, 60, DLQ_REPLAY_TOPIC);
	for (const claim of claims) {
		const data = claim.payload;
		if (
			!data ||
			typeof data !== 'object' ||
			Array.isArray(data) ||
			typeof data.bucketId !== 'string' ||
			typeof data.eventRowId !== 'string' ||
			typeof data.planDigest !== 'string'
		) {
			throw new DlqTriageError(409, 'DLQ_INVALID_INTENT', 'Invalid replay intent.');
		}
		const row = await bucketRepo(db).findById(worker.tenantId, data.bucketId);
		const found = await db.query<EventRow>(
			`SELECT * FROM ${eventTable(db)} WHERE tenant_id=$1 AND bucket_id=$2 AND id=$3 AND plan_digest=$4 AND state='queued'`,
			[worker.tenantId, data.bucketId, data.eventRowId, data.planDigest],
		);
		const event = found.rows[0];
		if (!row || !event || row.payload.bucketStatus !== 'replay_pending')
			throw new DlqTriageError(409, 'DLQ_EVENT_CHANGED', 'Replay event changed.');
		const admission = await new PostgresTenantRateLimiter(db, {
			capacity: 1,
			refillPerSecond: row.payload.replayRps,
		}).consume(worker.tenantId, `f57:replay:${row.id}`);
		if (!admission.allowed) {
			if (
				!(await outbox.retry(
					worker.tenantId,
					claim.id,
					claim.leaseId,
					Math.max(1, admission.retryAfterSeconds),
				))
			) {
				throw new DlqTriageError(409, 'DLQ_LEASE_LOST', 'Replay lease expired.');
			}
			return { status: 'throttled' as const };
		}
		const patch =
			event.patch_ref && event.patch_checksum
				? { ref: event.patch_ref, checksum: event.patch_checksum }
				: undefined;
		const operationId = `dlq:${event.id}:${data.planDigest}`;
		let receiptChecksum: string | null = null;
		try {
			const response = await callWithinReplayLease(async (signal) => {
				if (
					!(await authorize(worker, event.workflow_id, 'replay', {
						ref: event.payload_ref,
						checksum: event.payload_checksum,
						eventId: event.event_id,
					})) ||
					(patch && !(await authorize(worker, event.workflow_id, 'replay', patch)))
				)
					return null;
				if (signal.aborted) return null;
				return ReplayReceiptSchema.parse(
					await replay({
						tenantId: worker.tenantId,
						workflowId: event.workflow_id,
						eventId: event.event_id,
						payloadRef: event.payload_ref,
						payloadChecksum: event.payload_checksum,
						...(patch ? { patch } : {}),
						operationId,
						signal,
					}),
				);
			});
			if (response) {
				if (response.eventId === event.event_id && response.operationId === operationId) {
					receiptChecksum = sha256Canonical({
						receiptId: response.receiptId,
						operationId,
						eventId: event.event_id,
					});
				}
			}
		} catch {
			// A denial, exception, timeout or unverified receipt is not a successful replay.
		}
		return await markOutcome(
			coordinator,
			worker,
			{
				id: claim.id,
				leaseId: claim.leaseId,
				bucketId: row.id,
				eventRowId: event.id,
				planDigest: data.planDigest,
			},
			receiptChecksum,
		);
	}
	return null;
}

export class DlqTriageService {
	constructor(private readonly db: SqlQueryExecutor) {}
	async list(tenantId: string, limit = 50, offset = 0) {
		return await bucketRepo(this.db).listByTenant(tenantId, limit, offset);
	}
	async getById(tenantId: string, id: string) {
		return await bucketRepo(this.db).findById(tenantId, id);
	}
	async remove(
		principal: DlqPrincipal,
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		if (!(await bucketRepo(this.db).findById(principal.tenantId, id)))
			return { deleted: false, latencyMs: 0 };
		throw new DlqTriageError(
			409,
			'DLQ_HISTORY_IMMUTABLE',
			'Failed execution history cannot be deleted.',
		);
	}
}
