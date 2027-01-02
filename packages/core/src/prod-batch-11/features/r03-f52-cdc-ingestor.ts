import { randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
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
import { PostgresBatch11FeatureRepository } from '../db/batch11-postgres-repository';
import {
	CDC_DOCUMENT_BYTES,
	cdcTextDigest,
	normalizeR22AclTags,
	validateCdcCursorPair,
	validateDlpResult,
} from './r03-f52-cdc-integrity';

export const CDC_INGESTOR_EVENT_TYPE =
	'com.kestrel.r03.native_cdc_streaming_search_graphrag_ingestor.v1';
export const ALLOWED_CDC_SOURCES = [
	'postgres_wal',
	'google_drive',
	'slack',
	'notion',
	'git',
	'arxiv',
] as const;
export type CdcSourceType = (typeof ALLOWED_CDC_SOURCES)[number];
const Targets = z.enum(['r24_meilisearch', 'r42_lightrag']);
export type CdcIndexTarget = z.infer<typeof Targets>;
const TOPIC = 'nrj8n.cdc.index';
const Ref = z
	.string()
	.min(1)
	.max(255)
	.regex(/^[A-Za-z0-9_.:-]+$/);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
export class CdcIngestorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CdcIngestorError';
	}
}
export interface CdcPrincipal {
	tenantId: string;
	actorId: string;
}

/** A client requests a source range; it does not supply sample documents,
 * claimed counts/ACL tags/pressure/latency or target completion. */
export const CreateCdcBatchSchema = z
	.object({
		sourceType: z.enum(ALLOWED_CDC_SOURCES),
		streamName: Ref,
		fromCursor: z.string().min(1).max(512),
		toCursor: z.string().min(1).max(512),
		targets: z.array(Targets).min(1).max(2),
	})
	.strict();
export const UpdateCdcBatchSchema = z.object({ action: z.enum(['pause', 'resume']) }).strict();
export type CreateCdcBatchInput = z.infer<typeof CreateCdcBatchSchema>;
export type UpdateCdcBatchInput = z.infer<typeof UpdateCdcBatchSchema>;
const RecordSchema = z
	.object({
		eventId: Ref,
		documentId: Ref,
		sourceRevision: Ref,
		operation: z.enum(['upsert', 'delete']),
		contentRef: Ref.nullable(),
		contentDigest: Digest.nullable(),
		observedAt: z.string().datetime({ offset: true }),
	})
	.strict()
	.superRefine((row, context) => {
		if (row.operation === 'upsert' && (!row.contentRef || !row.contentDigest))
			context.addIssue({
				code: 'custom',
				message: 'Upsert requires actual content reference and checksum.',
			});
		if (row.operation === 'delete' && (row.contentRef !== null || row.contentDigest !== null))
			context.addIssue({ code: 'custom', message: 'Delete cannot carry raw content.' });
	});
export type CdcSourceRecord = z.infer<typeof RecordSchema>;
export const TrustedCdcPageSchema = CreateCdcBatchSchema.extend({
	flushReason: z.enum(['full', 'idle', 'end']),
	records: z.array(RecordSchema).min(1).max(2000),
}).strict();
export type CdcSourceLoader = (
	principal: CdcPrincipal,
	range: CreateCdcBatchInput,
	signal: AbortSignal,
) => Promise<unknown>;
export interface CdcAclDecision {
	eventId: string;
	documentId: string;
	aclVersion: string;
	tags: readonly string[];
}
export interface CdcAuthority {
	authorizeStream(
		principal: CdcPrincipal,
		sourceType: CdcSourceType,
		streamName: string,
		action: 'capture' | 'index' | 'read' | 'pause' | 'resume',
	): Promise<boolean>;
	resolveAcls(
		principal: CdcPrincipal,
		sourceType: CdcSourceType,
		streamName: string,
		records: readonly CdcSourceRecord[],
	): Promise<readonly CdcAclDecision[]>;
}
export type CdcContentLoader = (request: {
	tenantId: string;
	sourceType: CdcSourceType;
	streamName: string;
	eventId: string;
	documentId: string;
	contentRef: string;
	contentDigest: string;
	signal: AbortSignal;
}) => Promise<string>;
/** Must be the actual organization DLP policy, not a caller boolean or baseline regex. */
export type CdcDlpAdapter = (request: {
	tenantId: string;
	documentId: string;
	text: string;
	signal: AbortSignal;
}) => Promise<unknown>;
export type CdcIndexAdapter = (request: {
	tenantId: string;
	sourceType: CdcSourceType;
	streamName: string;
	eventId: string;
	documentId: string;
	sourceRevision: string;
	sourceOrder: number;
	target: CdcIndexTarget;
	operation: 'upsert' | 'delete';
	operationId: string;
	aclTags: readonly string[];
	aclVersion: string;
	redactedText: string | null;
	redactedDigest: string | null;
	signal: AbortSignal;
}) => Promise<unknown>;

export interface CdcIngestorPayload {
	sourceType: CdcSourceType;
	streamName: string;
	fromCursor: string;
	toCursor: string;
	targets: readonly CdcIndexTarget[];
	createdBy: string;
	batchDigestSha256: string;
	actualDocumentCount: number;
	newEventCount: number;
	deduplicatedEventCount: number;
	expectedTargetReceipts: number;
	indexedTargetReceipts: number;
	piiRedactedCount: number;
	earliestObservedAt: string;
	streamStatus: 'queued' | 'completed';
	endToEndLatencyMs: number | null;
	latencySlaMet: boolean | null;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}
type BatchRow = FeatureStateRow<CdcIngestorPayload>;
interface StreamRow extends Record<string, unknown> {
	committed_cursor: string;
	last_order: string | number;
	pending_batch_id: string | null;
	targets: unknown;
	paused: boolean;
}
interface EventRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	source_type: CdcSourceType;
	stream_name: string;
	event_id: string;
	document_id: string;
	source_revision: string;
	operation: 'upsert' | 'delete';
	content_ref: string | null;
	content_digest: string | null;
	observed_at: string | Date;
	source_order: number | string;
	acl_tags: unknown;
	acl_version: string;
	event_digest: string;
}
interface TargetRow extends Record<string, unknown> {
	event_row_id: string;
	target: CdcIndexTarget;
	batch_id: string;
	status: 'queued' | 'indexed';
	attempts: number;
}
function table(db: SqlQueryExecutor, name: string) {
	return qualifyNrj8nTable(db, name);
}
function repoFor(db: SqlQueryExecutor) {
	return new PostgresBatch11FeatureRepository<CdcIngestorPayload>(
		db,
		'nrj8n_cdc_stream_batches_f52',
	);
}
function normalizeRange(raw: CreateCdcBatchInput) {
	const input = CreateCdcBatchSchema.parse(raw);
	const cursors = validateCdcCursorPair(input.sourceType, input.fromCursor, input.toCursor);
	return {
		...input,
		fromCursor: cursors.from,
		toCursor: cursors.to,
		targets: [...new Set(input.targets)].sort(),
	};
}
function requirePrincipal(principal: CdcPrincipal) {
	for (const value of [principal.tenantId, principal.actorId])
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			value.includes('\0') ||
			Buffer.byteLength(value, 'utf8') > 255
		)
			throw new CdcIngestorError(400, 'INVALID_SCOPE', 'Invalid authenticated CDC scope.');
}
function eventFor(tenantId: string, payload: Omit<CdcIngestorPayload, 'cloudEvent'>) {
	return buildCloudEventEnvelope({
		type: CDC_INGESTOR_EVENT_TYPE,
		source: '/nrj8n/cdc',
		subject: payload.streamName,
		tenantId,
		data: {
			sourceType: payload.sourceType,
			streamName: payload.streamName,
			actualDocumentCount: payload.actualDocumentCount,
			expectedTargetReceipts: payload.expectedTargetReceipts,
			indexedTargetReceipts: payload.indexedTargetReceipts,
			streamStatus: payload.streamStatus,
			piiRedactedCount: payload.piiRedactedCount,
			batchDigestSha256: payload.batchDigestSha256,
			endToEndLatencyMs: payload.endToEndLatencyMs,
			latencySlaMet: payload.latencySlaMet,
			degradedFallbackUsed: payload.degradedFallbackUsed,
		},
	});
}
function normalizedAcls(records: readonly CdcSourceRecord[], decisions: readonly CdcAclDecision[]) {
	if (decisions.length !== records.length)
		throw new CdcIngestorError(403, 'CDC_ACL_DENIED', 'Authoritative ACL evidence incomplete.');
	const byId = new Map(decisions.map((x) => [x.eventId, x]));
	if (byId.size !== records.length)
		throw new CdcIngestorError(403, 'CDC_ACL_DENIED', 'Duplicate ACL evidence.');
	return records.map((record) => {
		const d = byId.get(record.eventId);
		if (!d || d.documentId !== record.documentId || !Ref.safeParse(d.aclVersion).success)
			throw new CdcIngestorError(
				403,
				'CDC_ACL_DENIED',
				'ACL decision does not bind document identity.',
			);
		return { ...record, aclTags: normalizeR22AclTags(d.tags), aclVersion: d.aclVersion };
	});
}
function streamScope(tenantId: string, sourceType: CdcSourceType, streamName: string) {
	return [tenantId, sourceType, streamName];
}
async function lockStream(
	db: SqlQueryExecutor,
	tenantId: string,
	sourceType: CdcSourceType,
	streamName: string,
) {
	const result = await db.query<StreamRow>(
		`SELECT committed_cursor,last_order,pending_batch_id,targets,paused FROM ${table(db, 'nrj8n_cdc_stream_offsets_f52')}
		WHERE tenant_id=$1 AND source_type=$2 AND stream_name=$3 FOR UPDATE`,
		streamScope(tenantId, sourceType, streamName),
	);
	if (!result.rows[0])
		throw new CdcIngestorError(404, 'CDC_STREAM_NOT_FOUND', 'CDC stream not found.');
	return result.rows[0];
}
function parseTargets(value: unknown) {
	return z
		.array(Targets)
		.min(1)
		.max(2)
		.parse(typeof value === 'string' ? JSON.parse(value) : value)
		.sort();
}
async function boundedSourceRead<T>(work: (signal: AbortSignal) => Promise<T>): Promise<T> {
	const controller = new AbortController();
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			work(controller.signal),
			new Promise<T>((_resolve, reject) => {
				timer = setTimeout(() => {
					controller.abort();
					reject(
						new CdcIngestorError(
							503,
							'CDC_SOURCE_TIMEOUT',
							'Connector or ACL authority timed out.',
						),
					);
				}, 15_000);
			}),
		]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}
function checkedOrder(value: number | string) {
	const n = Number(value);
	if (!Number.isSafeInteger(n) || n < 0) throw new Error('Invalid CDC source order.');
	return n;
}
function recordFrom(row: EventRow): CdcSourceRecord {
	return {
		eventId: row.event_id,
		documentId: row.document_id,
		sourceRevision: row.source_revision,
		operation: row.operation,
		contentRef: row.content_ref,
		contentDigest: row.content_digest,
		observedAt: new Date(row.observed_at).toISOString(),
	};
}

/** Load an actual connector page non-destructively. The connector must not
 * acknowledge its source offset until readCdcStreamCursor reports commit. */
export async function captureCdcBatchTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: CdcPrincipal,
	key: string,
	raw: CreateCdcBatchInput,
	loader: CdcSourceLoader,
	authority: CdcAuthority,
) {
	requirePrincipal(principal);
	const range = normalizeRange(raw);
	if (!(await authority.authorizeStream(principal, range.sourceType, range.streamName, 'capture')))
		throw new CdcIngestorError(403, 'CDC_STREAM_FORBIDDEN', 'CDC source denied.');
	return await coordinator.execute(
		{ ...principal, operation: 'nrj8n.cdc.capture', idempotencyKey: key, request: range },
		async (db) => {
			if (
				!(await authority.authorizeStream(principal, range.sourceType, range.streamName, 'capture'))
			)
				throw new CdcIngestorError(403, 'CDC_STREAM_FORBIDDEN', 'CDC source denied.');
			const page = TrustedCdcPageSchema.parse(
				await boundedSourceRead(async (signal) => await loader(principal, range, signal)),
			);
			const received = normalizeRange({
				sourceType: page.sourceType,
				streamName: page.streamName,
				fromCursor: page.fromCursor,
				toCursor: page.toCursor,
				targets: page.targets,
			});
			if (
				received.sourceType !== range.sourceType ||
				received.streamName !== range.streamName ||
				received.fromCursor !== range.fromCursor ||
				received.toCursor !== range.toCursor ||
				canonicalNrj8nJson(received.targets) !== canonicalNrj8nJson(range.targets)
			) {
				throw new CdcIngestorError(
					403,
					'CDC_SOURCE_SCOPE_MISMATCH',
					'Connector page does not match requested source scope.',
				);
			}
			if (page.flushReason === 'full' && page.records.length < 500)
				throw new CdcIngestorError(
					400,
					'CDC_BATCH_SIZE',
					'Full CDC pages must contain 500–2,000 real records.',
				);
			if (new Set(page.records.map((record) => record.eventId)).size !== page.records.length)
				throw new CdcIngestorError(
					409,
					'CDC_DUPLICATE_EVENT',
					'Connector page has duplicate event IDs.',
				);
			const now = Date.now();
			const normalized = page.records.map((record) => {
				const time = Date.parse(record.observedAt);
				if (!Number.isFinite(time) || time > now)
					throw new CdcIngestorError(
						400,
						'CDC_INVALID_OBSERVED_TIME',
						'Invalid trusted source observation time.',
					);
				return { ...record, observedAt: new Date(time).toISOString() };
			});
			const docs = normalizedAcls(
				normalized,
				await boundedSourceRead(
					async () =>
						await authority.resolveAcls(principal, range.sourceType, range.streamName, normalized),
				),
			);
			const batchDigest = sha256Canonical({ range, flushReason: page.flushReason, docs });
			const batchKey = sha256Canonical(range);
			const repo = repoFor(db);
			// Serialize admission per tenant to make actual outstanding target count bounded across streams.
			await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [
				`nrj8n-cdc:${principal.tenantId}`,
			]);
			const offsets = table(db, 'nrj8n_cdc_stream_offsets_f52');
			await db.query(
				`INSERT INTO ${offsets}(tenant_id,source_type,stream_name,committed_cursor,targets)
			VALUES($1,$2,$3,$4,$5::jsonb) ON CONFLICT DO NOTHING`,
				[
					...streamScope(principal.tenantId, range.sourceType, range.streamName),
					range.fromCursor,
					JSON.stringify(range.targets),
				],
			);
			const stream = await lockStream(db, principal.tenantId, range.sourceType, range.streamName);
			if (canonicalNrj8nJson(parseTargets(stream.targets)) !== canonicalNrj8nJson(range.targets))
				throw new CdcIngestorError(
					409,
					'CDC_TARGETS_CHANGED',
					'Source stream target contract is immutable.',
				);
			const prior = await repo.findByIdempotencyKey(principal.tenantId, batchKey);
			if (prior) {
				if (prior.payload.batchDigestSha256 !== batchDigest)
					throw new CdcIngestorError(
						409,
						'CDC_BATCH_IDENTITY_CONFLICT',
						'Connector range replay changed its data or ACL.',
					);
				return {
					batchId: prior.id,
					actualDocumentCount: prior.payload.actualDocumentCount,
					indexedTargetReceipts: prior.payload.indexedTargetReceipts,
					status: prior.payload.streamStatus,
				};
			}
			if (stream.paused || stream.pending_batch_id !== null)
				throw new CdcIngestorError(
					429,
					'CDC_BACKPRESSURE_ACTIVE',
					'Existing batch is not acknowledged, or source is paused; retry without advancing its cursor.',
				);
			if (stream.committed_cursor !== range.fromCursor)
				throw new CdcIngestorError(
					409,
					'CDC_CURSOR_CONFLICT',
					'Connector cursor differs from committed source offset.',
				);
			const events = table(db, 'nrj8n_cdc_events_f52'),
				receipts = table(db, 'nrj8n_cdc_index_receipts_f52');
			const existing = await db.query<EventRow>(
				`SELECT * FROM ${events} WHERE tenant_id=$1 AND source_type=$2 AND stream_name=$3 AND event_id=ANY($4::text[])`,
				[
					...streamScope(principal.tenantId, range.sourceType, range.streamName),
					docs.map((x) => x.eventId),
				],
			);
			const existingById = new Map(existing.rows.map((row) => [row.event_id, row]));
			const fresh = docs.filter((doc) => {
				const found = existingById.get(doc.eventId);
				if (found && found.event_digest !== sha256Canonical(doc))
					throw new CdcIngestorError(
						409,
						'CDC_EVENT_IDENTITY_CONFLICT',
						'Overlapping source event changed its content or ACL identity.',
					);
				return !found;
			});
			const pressure = await db.query<{ count: string | number }>(
				`SELECT count(*) AS count FROM ${receipts} WHERE tenant_id=$1 AND status='queued'`,
				[principal.tenantId],
			);
			const pending = checkedOrder(pressure.rows[0]?.count ?? '0');
			const expected = fresh.length * range.targets.length;
			if (pending + expected > 12_000)
				throw new CdcIngestorError(
					429,
					'CDC_BACKPRESSURE_ACTIVE',
					'Tenant has too many unacknowledged target receipts.',
				);
			const earliest = docs.map((doc) => doc.observedAt).sort()[0];
			if (!earliest) throw new CdcIngestorError(400, 'CDC_EMPTY_BATCH', 'Connector page is empty.');
			const data: Omit<CdcIngestorPayload, 'cloudEvent'> = {
				...range,
				createdBy: principal.actorId,
				batchDigestSha256: batchDigest,
				actualDocumentCount: docs.length,
				newEventCount: fresh.length,
				deduplicatedEventCount: docs.length - fresh.length,
				expectedTargetReceipts: expected,
				indexedTargetReceipts: 0,
				piiRedactedCount: 0,
				earliestObservedAt: earliest,
				streamStatus: expected === 0 ? 'completed' : 'queued',
				endToEndLatencyMs: null,
				latencySlaMet: null,
				degradedFallbackUsed: false,
			};
			const created = await repo.createIdempotent({
				tenantId: principal.tenantId,
				idempotencyKey: batchKey,
				createdBy: principal.actorId,
				payload: { ...data, cloudEvent: eventFor(principal.tenantId, data) },
			});
			if (created.deduplicated)
				throw new CdcIngestorError(409, 'CDC_BATCH_CHANGED', 'Source batch reservation changed.');
			let order = checkedOrder(stream.last_order);
			const outbox = new PostgresNrj8nOutbox(db);
			for (const doc of fresh) {
				const id = randomUUID();
				order += 1;
				if (!Number.isSafeInteger(order))
					throw new CdcIngestorError(409, 'CDC_ORDER_EXHAUSTED', 'CDC stream sequence exhausted.');
				await db.query(
					`INSERT INTO ${events}
				(id,tenant_id,source_type,stream_name,event_id,document_id,source_revision,operation,content_ref,content_digest,observed_at,
					source_order,acl_tags,acl_version,event_digest)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15)`,
					[
						id,
						principal.tenantId,
						range.sourceType,
						range.streamName,
						doc.eventId,
						doc.documentId,
						doc.sourceRevision,
						doc.operation,
						doc.contentRef,
						doc.contentDigest,
						doc.observedAt,
						order,
						JSON.stringify(doc.aclTags),
						doc.aclVersion,
						sha256Canonical(doc),
					],
				);
				for (const target of range.targets) {
					await db.query(
						`INSERT INTO ${receipts}(tenant_id,event_row_id,target,batch_id,status) VALUES($1,$2,$3,$4,'queued')`,
						[principal.tenantId, id, target, created.row.id],
					);
					await outbox.enqueue({
						tenantId: principal.tenantId,
						eventKey: `cdc:${id}:${target}`,
						topic: TOPIC,
						payload: { batchId: created.row.id, eventRowId: id, target },
					});
				}
			}
			await db.query(
				`UPDATE ${offsets} SET last_order=$1,committed_cursor=$2,pending_batch_id=$3 WHERE tenant_id=$4 AND source_type=$5 AND stream_name=$6`,
				[
					order,
					expected === 0 ? range.toCursor : stream.committed_cursor,
					expected === 0 ? null : created.row.id,
					...streamScope(principal.tenantId, range.sourceType, range.streamName),
				],
			);
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F52',
				entityId: created.row.id,
				action: 'capture_batch',
				latencyMs: 0,
			});
			return {
				batchId: created.row.id,
				actualDocumentCount: docs.length,
				indexedTargetReceipts: 0,
				status: data.streamStatus,
			};
		},
	);
}

export async function readCdcStreamCursor(
	db: SqlQueryExecutor,
	principal: CdcPrincipal,
	sourceType: CdcSourceType,
	streamName: string,
	authority: CdcAuthority,
) {
	requirePrincipal(principal);
	if (!(await authority.authorizeStream(principal, sourceType, streamName, 'read')))
		throw new CdcIngestorError(404, 'CDC_STREAM_NOT_FOUND', 'Source not found.');
	const rr = await db.query<StreamRow>(
		`SELECT committed_cursor,last_order,pending_batch_id,targets,paused FROM ${table(db, 'nrj8n_cdc_stream_offsets_f52')}
		WHERE tenant_id=$1 AND source_type=$2 AND stream_name=$3`,
		streamScope(principal.tenantId, sourceType, streamName),
	);
	const row = rr.rows[0];
	return row
		? {
				committedCursor: row.committed_cursor,
				pendingBatchId: row.pending_batch_id,
				paused: row.paused,
				lastOrder: checkedOrder(row.last_order),
			}
		: null;
}
export async function setCdcStreamPauseTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: CdcPrincipal,
	sourceType: CdcSourceType,
	streamName: string,
	key: string,
	raw: UpdateCdcBatchInput,
	authority: CdcAuthority,
) {
	requirePrincipal(principal);
	const input = UpdateCdcBatchSchema.parse(raw);
	if (!(await authority.authorizeStream(principal, sourceType, streamName, input.action)))
		throw new CdcIngestorError(404, 'CDC_STREAM_NOT_FOUND', 'Source not found.');
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.cdc.pause',
			idempotencyKey: key,
			request: { sourceType, streamName, action: input.action },
		},
		async (db) => {
			await lockStream(db, principal.tenantId, sourceType, streamName);
			if (!(await authority.authorizeStream(principal, sourceType, streamName, input.action)))
				throw new CdcIngestorError(403, 'CDC_STREAM_FORBIDDEN', 'Source denied.');
			await db.query(
				`UPDATE ${table(db, 'nrj8n_cdc_stream_offsets_f52')} SET paused=$1 WHERE tenant_id=$2 AND source_type=$3 AND stream_name=$4`,
				[input.action === 'pause', ...streamScope(principal.tenantId, sourceType, streamName)],
			);
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F52',
				entityId: streamName,
				action: `stream_${input.action}`,
				latencyMs: 0,
			});
			return { paused: input.action === 'pause' };
		},
	);
}

const IndexReceiptSchema = z
	.object({
		operationId: Ref,
		eventId: Ref,
		documentId: Ref,
		sourceOrder: z.number().int().positive(),
		target: Targets,
		providerReceiptId: Ref,
		indexState: z.enum(['searchable', 'deleted']),
		redactedDigest: Digest.nullable(),
	})
	.strict();
type Lease = {
	id: string;
	leaseId: string;
	batchId: string;
	eventRowId: string;
	target: CdcIndexTarget;
};
type IndexOutcome = {
	receiptDigest: string;
	redactedCount: number;
	policyVersion: string | null;
	redactedDigest: string | null;
} | null;
async function completeIndexReceipt(
	coordinator: Nrj8nMutationCoordinator,
	worker: CdcPrincipal,
	lease: Lease,
	outcome: IndexOutcome,
) {
	return await coordinator.execute(
		{
			...worker,
			operation: 'nrj8n.cdc.index-outcome',
			idempotencyKey: sha256Canonical({ id: lease.id, leaseId: lease.leaseId }),
			request: { ...lease, outcome },
		},
		async (db) => {
			const owned = await db.query(
				`SELECT id FROM ${table(db, 'nrj8n_mutation_outbox')} WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4
			AND delivered_at IS NULL AND lease_until>clock_timestamp() AND payload_json->>'batchId'=$5 AND payload_json->>'eventRowId'=$6 AND payload_json->>'target'=$7 FOR UPDATE`,
				[
					worker.tenantId,
					lease.id,
					lease.leaseId,
					TOPIC,
					lease.batchId,
					lease.eventRowId,
					lease.target,
				],
			);
			if (owned.rowCount !== 1)
				throw new CdcIngestorError(409, 'CDC_LEASE_LOST', 'CDC target lease expired.');
			const repo = repoFor(db),
				prior = await repo.findById(worker.tenantId, lease.batchId);
			if (!prior) throw new CdcIngestorError(404, 'CDC_BATCH_NOT_FOUND', 'CDC batch not found.');
			const stream = await lockStream(
				db,
				worker.tenantId,
				prior.payload.sourceType,
				prior.payload.streamName,
			);
			const batch = await repo.findById(worker.tenantId, lease.batchId);
			if (!batch || batch.payload.streamStatus !== 'queued' || stream.pending_batch_id !== batch.id)
				throw new CdcIngestorError(409, 'CDC_BATCH_CHANGED', 'Batch is no longer pending.');
			const receipts = table(db, 'nrj8n_cdc_index_receipts_f52');
			const found = await db.query<TargetRow>(
				`SELECT * FROM ${receipts} WHERE tenant_id=$1 AND event_row_id=$2 AND target=$3 AND batch_id=$4 AND status='queued' FOR UPDATE`,
				[worker.tenantId, lease.eventRowId, lease.target, lease.batchId],
			);
			const target = found.rows[0];
			if (!target)
				throw new CdcIngestorError(
					409,
					'CDC_RECEIPT_CHANGED',
					'Index target already completed or missing.',
				);
			const outbox = new PostgresNrj8nOutbox(db);
			if (!outcome) {
				if (
					!(await outbox.retry(
						worker.tenantId,
						lease.id,
						lease.leaseId,
						Math.min(60, 2 ** Math.min(target.attempts, 6)),
					))
				)
					throw new CdcIngestorError(409, 'CDC_LEASE_LOST', 'CDC lease expired.');
				await db.query(
					`UPDATE ${receipts} SET attempts=attempts+1 WHERE tenant_id=$1 AND event_row_id=$2 AND target=$3`,
					[worker.tenantId, lease.eventRowId, lease.target],
				);
				const retryData: Omit<CdcIngestorPayload, 'cloudEvent'> = {
					...batch.payload,
					degradedFallbackUsed: true,
				};
				await repo.updateWithOptimisticLock({
					tenantId: worker.tenantId,
					id: batch.id,
					expectedVersion: batch.version,
					payload: { ...retryData, cloudEvent: eventFor(worker.tenantId, retryData) },
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: worker.tenantId,
					actorId: worker.actorId,
					featureId: 'R03-F52',
					entityId: batch.id,
					action: 'index_retry',
					latencyMs: 0,
				});
				return {
					batchId: batch.id,
					status: 'retrying',
					indexedTargetReceipts: batch.payload.indexedTargetReceipts,
				};
			}
			if (!(await outbox.complete(worker.tenantId, lease.id, lease.leaseId)))
				throw new CdcIngestorError(409, 'CDC_LEASE_LOST', 'CDC lease expired.');
			await db.query(
				`UPDATE ${receipts} SET status='indexed',attempts=attempts+1,receipt_digest=$1,redacted_count=$2,policy_version=$3,redacted_digest=$4,indexed_at=clock_timestamp()
			WHERE tenant_id=$5 AND event_row_id=$6 AND target=$7`,
				[
					outcome.receiptDigest,
					outcome.redactedCount,
					outcome.policyVersion,
					outcome.redactedDigest,
					worker.tenantId,
					lease.eventRowId,
					lease.target,
				],
			);
			const indexed = batch.payload.indexedTargetReceipts + 1,
				completed = indexed === batch.payload.expectedTargetReceipts;
			if (indexed > batch.payload.expectedTargetReceipts)
				throw new Error('CDC receipt aggregate overflow.');
			const latency = completed
				? Math.max(0, Date.now() - Date.parse(batch.payload.earliestObservedAt))
				: null;
			// Count redactions once per event (not once per destination).
			const redactions = await db.query<{ redacted_total: string | number }>(
				`SELECT coalesce(sum(n),0) AS redacted_total FROM
			(SELECT max(redacted_count) AS n FROM ${receipts} WHERE tenant_id=$1 AND batch_id=$2 AND status='indexed' GROUP BY event_row_id) counted`,
				[worker.tenantId, batch.id],
			);
			const data: Omit<CdcIngestorPayload, 'cloudEvent'> = {
				...batch.payload,
				indexedTargetReceipts: indexed,
				piiRedactedCount: checkedOrder(redactions.rows[0]?.redacted_total ?? 0),
				streamStatus: completed ? 'completed' : 'queued',
				endToEndLatencyMs: latency,
				latencySlaMet: latency === null ? null : latency < 5000,
				degradedFallbackUsed: batch.payload.degradedFallbackUsed || target.attempts > 0,
			};
			const saved = await repo.updateWithOptimisticLock({
				tenantId: worker.tenantId,
				id: batch.id,
				expectedVersion: batch.version,
				payload: { ...data, cloudEvent: eventFor(worker.tenantId, data) },
			});
			if (!saved) throw new CdcIngestorError(409, 'CDC_BATCH_CHANGED', 'Batch changed.');
			if (completed) {
				await db.query(
					`UPDATE ${table(db, 'nrj8n_cdc_stream_offsets_f52')} SET committed_cursor=$1,pending_batch_id=NULL
				WHERE tenant_id=$2 AND source_type=$3 AND stream_name=$4 AND pending_batch_id=$5`,
					[
						data.toCursor,
						...streamScope(worker.tenantId, data.sourceType, data.streamName),
						batch.id,
					],
				);
			}
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: worker.tenantId,
				actorId: worker.actorId,
				featureId: 'R03-F52',
				entityId: batch.id,
				action: 'index_receipt',
				latencyMs: 0,
			});
			return {
				batchId: batch.id,
				status: saved.payload.streamStatus,
				indexedTargetReceipts: indexed,
			};
		},
	);
}

/** Target provider must perform real scoped indexing/deletion with idempotent
 * operation ID and source-order CAS, and verify searchable/deleted state. */
export async function dispatchCdcIndex(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	worker: CdcPrincipal,
	authority: CdcAuthority,
	load: CdcContentLoader,
	dlp: CdcDlpAdapter,
	index: CdcIndexAdapter,
) {
	requirePrincipal(worker);
	const outbox = new PostgresNrj8nOutbox(db),
		claims = await outbox.claim(worker.tenantId, 1, 60, TOPIC);
	for (const claim of claims) {
		const data = claim.payload;
		if (
			!data ||
			typeof data !== 'object' ||
			Array.isArray(data) ||
			typeof data.batchId !== 'string' ||
			typeof data.eventRowId !== 'string' ||
			!Targets.safeParse(data.target).success
		)
			throw new CdcIngestorError(409, 'CDC_INVALID_INTENT', 'Invalid index intent.');
		const target = Targets.parse(data.target),
			batch = await repoFor(db).findById(worker.tenantId, data.batchId);
		const events = table(db, 'nrj8n_cdc_events_f52'),
			receipts = table(db, 'nrj8n_cdc_index_receipts_f52');
		const found = await db.query<EventRow>(
			`SELECT ev.* FROM ${events} ev JOIN ${receipts} receipt
			ON receipt.tenant_id=ev.tenant_id AND receipt.event_row_id=ev.id
			WHERE ev.tenant_id=$1 AND ev.id=$2 AND receipt.batch_id=$3 AND receipt.target=$4 AND receipt.status='queued'`,
			[worker.tenantId, data.eventRowId, data.batchId, target],
		);
		const doc = found.rows[0];
		if (
			!batch ||
			!doc ||
			batch.payload.streamStatus !== 'queued' ||
			doc.source_type !== batch.payload.sourceType ||
			doc.stream_name !== batch.payload.streamName
		)
			throw new CdcIngestorError(409, 'CDC_RECEIPT_CHANGED', 'CDC event is no longer pending.');
		const storedTags = normalizeR22AclTags(
			typeof doc.acl_tags === 'string' ? JSON.parse(doc.acl_tags) : doc.acl_tags,
		);
		if (
			sha256Canonical({ ...recordFrom(doc), aclTags: storedTags, aclVersion: doc.acl_version }) !==
			doc.event_digest
		)
			throw new CdcIngestorError(
				409,
				'CDC_EVENT_INTEGRITY_FAILED',
				'Stored CDC source identity is invalid.',
			);
		const order = checkedOrder(doc.source_order);
		const earlier = await db.query<{ pending: boolean }>(
			`SELECT EXISTS(SELECT 1 FROM ${events} old JOIN ${receipts} r ON old.tenant_id=r.tenant_id AND old.id=r.event_row_id
			WHERE old.tenant_id=$1 AND old.source_type=$2 AND old.stream_name=$3 AND old.document_id=$4 AND old.source_order<$5 AND r.target=$6 AND r.status='queued') AS pending`,
			[worker.tenantId, doc.source_type, doc.stream_name, doc.document_id, order, target],
		);
		const admission = await new PostgresTenantRateLimiter(db, {
			capacity: 10,
			refillPerSecond: 50,
		}).consume(
			worker.tenantId,
			`f52:${sha256Canonical([doc.source_type, doc.stream_name, target])}`,
		);
		if (Object.is(earlier.rows[0]?.pending, true) || !admission.allowed) {
			if (
				!(await outbox.retry(
					worker.tenantId,
					claim.id,
					claim.leaseId,
					Math.max(1, admission.retryAfterSeconds),
				))
			)
				throw new CdcIngestorError(409, 'CDC_LEASE_LOST', 'CDC lease expired.');
			return { status: 'backpressured' };
		}
		const requester = { tenantId: worker.tenantId, actorId: batch.payload.createdBy };
		let outcome: IndexOutcome = null;
		const controller = new AbortController();
		let timer: ReturnType<typeof setTimeout> | undefined;
		const operationId = `cdc:${doc.id}:${target}`;
		try {
			await Promise.race([
				(async () => {
					if (
						!(await authority.authorizeStream(worker, doc.source_type, doc.stream_name, 'index')) ||
						!(await authority.authorizeStream(
							requester,
							doc.source_type,
							doc.stream_name,
							'capture',
						))
					)
						return;
					const current = normalizedAcls(
						[recordFrom(doc)],
						await authority.resolveAcls(requester, doc.source_type, doc.stream_name, [
							recordFrom(doc),
						]),
					)[0];
					if (
						!current ||
						current.aclVersion !== doc.acl_version ||
						canonicalNrj8nJson(current.aclTags) !== canonicalNrj8nJson(storedTags) ||
						controller.signal.aborted
					)
						return;
					let redactedText: string | null = null,
						redactedDigest: string | null = null,
						redactedCount = 0,
						policyVersion: string | null = null;
					if (doc.operation === 'upsert') {
						if (!doc.content_ref || !doc.content_digest) return;
						const raw = await load({
							tenantId: worker.tenantId,
							sourceType: doc.source_type,
							streamName: doc.stream_name,
							eventId: doc.event_id,
							documentId: doc.document_id,
							contentRef: doc.content_ref,
							contentDigest: doc.content_digest,
							signal: controller.signal,
						});
						if (
							typeof raw !== 'string' ||
							Buffer.byteLength(raw, 'utf8') > CDC_DOCUMENT_BYTES ||
							cdcTextDigest(raw) !== doc.content_digest ||
							controller.signal.aborted
						)
							return;
						const cleaned = validateDlpResult(
							raw,
							await dlp({
								tenantId: worker.tenantId,
								documentId: doc.document_id,
								text: raw,
								signal: controller.signal,
							}),
						);
						redactedText = cleaned.text;
						redactedDigest = cleaned.outputDigest;
						redactedCount = cleaned.redactedCount;
						policyVersion = cleaned.policyVersion;
					}
					// Recheck authoritative ACL after content preparation and before external indexing.
					const finalAcl = normalizedAcls(
						[recordFrom(doc)],
						await authority.resolveAcls(requester, doc.source_type, doc.stream_name, [
							recordFrom(doc),
						]),
					)[0];
					if (
						!finalAcl ||
						finalAcl.aclVersion !== current.aclVersion ||
						canonicalNrj8nJson(finalAcl.aclTags) !== canonicalNrj8nJson(current.aclTags) ||
						controller.signal.aborted
					)
						return;
					const response = IndexReceiptSchema.parse(
						await index({
							tenantId: worker.tenantId,
							sourceType: doc.source_type,
							streamName: doc.stream_name,
							eventId: doc.event_id,
							documentId: doc.document_id,
							sourceRevision: doc.source_revision,
							sourceOrder: order,
							target,
							operation: doc.operation,
							operationId,
							aclTags: current.aclTags,
							aclVersion: current.aclVersion,
							redactedText,
							redactedDigest,
							signal: controller.signal,
						}),
					);
					if (
						controller.signal.aborted ||
						response.operationId !== operationId ||
						response.eventId !== doc.event_id ||
						response.documentId !== doc.document_id ||
						response.sourceOrder !== order ||
						response.target !== target ||
						response.redactedDigest !== redactedDigest ||
						response.indexState !== (doc.operation === 'upsert' ? 'searchable' : 'deleted')
					)
						return;
					outcome = {
						receiptDigest: sha256Canonical(response),
						redactedCount,
						policyVersion,
						redactedDigest,
					};
				})(),
				new Promise<void>((_resolve, reject) => {
					timer = setTimeout(() => {
						controller.abort();
						reject(new Error('CDC index deadline exceeded.'));
					}, 15_000);
				}),
			]);
		} catch {
			/* ACL/DLP/integrity/provider failure never reaches accepted receipt. */
		} finally {
			if (timer !== undefined) clearTimeout(timer);
		}
		return await completeIndexReceipt(
			coordinator,
			worker,
			{ id: claim.id, leaseId: claim.leaseId, batchId: batch.id, eventRowId: doc.id, target },
			outcome,
		);
	}
	return null;
}

export class CdcIngestorService {
	constructor(private readonly db: SqlQueryExecutor) {}
	async list(principal: CdcPrincipal, limit = 50, offset = 0) {
		return { items: await repoFor(this.db).listByTenant(principal.tenantId, limit, offset) };
	}
	async getById(principal: CdcPrincipal, id: string) {
		return { record: await repoFor(this.db).findById(principal.tenantId, id) };
	}
	async remove(
		principal: CdcPrincipal,
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		if (!(await repoFor(this.db).findById(principal.tenantId, id)))
			return { deleted: false, latencyMs: 0 };
		throw new CdcIngestorError(
			409,
			'CDC_HISTORY_IMMUTABLE',
			'CDC batch history cannot be deleted.',
		);
	}
}
