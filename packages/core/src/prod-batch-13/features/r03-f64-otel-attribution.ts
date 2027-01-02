import { createHash, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	assertTraceRevision,
	computeAttribution,
	verifySignedTrace,
	verifyCostReference,
	type TraceBatchEvidence,
	type SignedTraceBatch,
	type TraceCostEvidence,
	type VerifiedCostEvidence,
} from './r03-f64-trace-evidence';

export const OTEL_ATTRIBUTION_EVENT_TYPE =
	'com.kestrel.r03.end_to_end_opentelemetry_r07_cost_latency_attribution.v1';
const TOPIC = 'nrj8n.r07.trace-attribution';
const ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,128}$/),
	hex = z.string().regex(/^[a-f0-9]{64}$/);
const trace = z
	.string()
	.regex(/^[a-f0-9]{32}$/)
	.refine((v) => !/^0+$/.test(v));
export const CreateOtelAttributionSchema = z
	.object({
		workflowId: ref,
		executionId: ref,
		traceId: trace,
		revision: z.number().int().min(1).max(2_147_483_647),
	})
	.strict();
export const UpdateOtelAttributionSchema = z
	.object({ version: z.number().int().positive(), action: z.literal('archive_exported') })
	.strict();
export type CreateOtelAttributionInput = z.infer<typeof CreateOtelAttributionSchema>;
export type UpdateOtelAttributionInput = z.infer<typeof UpdateOtelAttributionSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'ingest' | 'read' | 'export' | 'archive';
type Request = CreateOtelAttributionInput;
export type TraceAuthority = {
	authorize(principal: Principal, request: Request, action: Action): Promise<boolean>;
	/** Actual trusted workflow/department ownership, not caller supplied labels. */
	resolveExecution(
		principal: Principal,
		request: Request,
	): Promise<{
		tenantId: string;
		workflowId: string;
		executionId: string;
		departmentId: string;
		traceId: string;
	} | null>;
	readTrace(principal: Principal, request: Request): Promise<SignedTraceBatch | null>;
	resolveSigner(principal: Principal, keyId: string, request: Request): Promise<KeyObject | null>;
	/** Must reconcile exact measured canonical F11 usage event/cost, verified
	 * against the current tenant, trace, node span, and execution. */
	resolveMeasuredCost(
		principal: Principal,
		request: Request,
		cost: TraceCostEvidence,
	): Promise<VerifiedCostEvidence | null>;
};
export type TraceExportRequest = {
	tenantId: string;
	traceId: string;
	executionId: string;
	revision: number;
	traceDigest: string;
	eventKey: string;
};
export type TraceExporter = {
	lookup(principal: Principal, request: TraceExportRequest): Promise<unknown>;
	send(
		principal: Principal,
		request: TraceExportRequest,
		evidence: OtelAttributionPayload,
	): Promise<unknown>;
};
const Receipt = z
	.object({
		tenantId: ref,
		traceId: trace,
		executionId: ref,
		revision: z.number().int().positive(),
		traceDigest: hex,
		eventKey: ref.max(128),
		receiptId: ref,
		accepted: z.literal(true),
		observedAtMs: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
	})
	.strict();
type ExportReceipt = z.infer<typeof Receipt>;
export interface OtelAttributionPayload {
	batch: TraceBatchEvidence;
	traceDigest: string;
	metrics: ReturnType<typeof computeAttribution>;
}
type Row = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	trace_id: string;
	execution_id: string;
	revision: number;
	version: number;
	payload_json: OtelAttributionPayload;
	trace_digest: string;
	status: 'pending' | 'exported_r07' | 'archived';
	receipt_json: ExportReceipt | null;
};
type HeadRow = Record<string, unknown> & { last_revision: number; last_id: string | null };
export class OtelAttributionError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'OtelAttributionError';
	}
}
const hash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_otel_cost_attribution_f64');
const heads = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_trace_heads_f64');
const denied = () =>
	new OtelAttributionError(
		403,
		'TRACE_ACCESS_DENIED',
		'Trace scope or trusted measurement unavailable.',
	);
function scope(p: Principal) {
	ref.parse(p.tenantId);
	ref.parse(p.actorId);
}
function requestFrom(batch: TraceBatchEvidence): Request {
	return {
		workflowId: batch.workflowId,
		executionId: batch.executionId,
		traceId: batch.traceId,
		revision: batch.revision,
	};
}
async function find(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	return (
		(
			await db.query<Row>(
				`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[tenantId, id],
			)
		).rows[0] ?? null
	);
}
async function verifiedPayload(p: Principal, request: Request, authority: TraceAuthority) {
	const binding = await authority.resolveExecution(p, request);
	if (
		!binding ||
		binding.tenantId !== p.tenantId ||
		binding.workflowId !== request.workflowId ||
		binding.executionId !== request.executionId ||
		binding.traceId !== request.traceId
	)
		throw denied();
	const signed = await authority.readTrace(p, request);
	if (!signed)
		throw new OtelAttributionError(
			503,
			'TRACE_EVIDENCE_UNAVAILABLE',
			'Trusted finalized trace manifest unavailable.',
		);
	const signer = await authority.resolveSigner(p, signed.keyId, request);
	if (!signer) throw denied();
	const { batch, traceDigest } = verifySignedTrace(
		signed,
		signer,
		{ ...request, tenantId: p.tenantId, departmentId: binding.departmentId },
		Date.now(),
	);
	// Cost data is not accepted merely because it appeared beside an OTel span.
	// Require canonical measured F11 evidence for each unique source/event ref.
	for (let offset = 0; offset < batch.costs.length; offset += 16) {
		await Promise.all(
			batch.costs.slice(offset, offset + 16).map(async (cost) => {
				const receipt = await authority.resolveMeasuredCost(p, request, cost);
				if (!receipt)
					throw new OtelAttributionError(
						503,
						'TRACE_COST_EVIDENCE_UNAVAILABLE',
						'Canonical usage cost receipt unavailable.',
					);
				verifyCostReference(batch, cost, receipt);
			}),
		);
	}
	return {
		payload: { batch, traceDigest, metrics: computeAttribution(batch) },
		signerId: signed.keyId,
		signatureHex: signed.signatureHex,
	};
}
async function persistTrace(
	db: SqlQueryExecutor,
	p: Principal,
	id: string,
	verified: Awaited<ReturnType<typeof verifiedPayload>>,
) {
	const { payload, signerId, signatureHex } = verified,
		b = payload.batch,
		keys = [p.tenantId, b.traceId, b.executionId];
	await db.query(
		`INSERT INTO ${heads(db)}(tenant_id,trace_id,execution_id,last_revision) VALUES($1,$2,$3,0) ON CONFLICT DO NOTHING`,
		keys,
	);
	const head = (
		await db.query<HeadRow>(
			`SELECT last_revision,last_id FROM ${heads(db)} WHERE tenant_id=$1 AND trace_id=$2 AND execution_id=$3 FOR UPDATE`,
			keys,
		)
	).rows[0];
	if (!head) throw new OtelAttributionError(409, 'TRACE_HEAD_MISSING', 'Trace head missing.');
	const existing = await find(db, p.tenantId, id);
	if (existing) {
		if (existing.trace_digest !== payload.traceDigest)
			throw new OtelAttributionError(
				409,
				'TRACE_REVISION_CONFLICT',
				'The same trace revision contains differing evidence.',
			);
		return {
			id,
			status: existing.status,
			revision: b.revision,
			eventDeduplicated: true,
			continuityBasisPoints: existing.payload_json.metrics.continuityBasisPoints,
		};
	}
	if (b.revision !== head.last_revision + 1)
		throw new OtelAttributionError(
			409,
			'TRACE_REVISION_CONFLICT',
			'Trace revision must append to current evidence.',
		);
	if (head.last_id) {
		const previous = await find(db, p.tenantId, head.last_id);
		if (!previous)
			throw new OtelAttributionError(409, 'TRACE_HEAD_MISSING', 'Previous trace revision missing.');
		assertTraceRevision(previous.payload_json.batch, b);
	}
	await db.query(
		`INSERT INTO ${table(db)}(id,tenant_id,trace_id,execution_id,revision,payload_json,trace_digest,signer_id,signature_hex,status)
	VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,'pending')`,
		[
			id,
			...keys,
			b.revision,
			canonicalNrj8nJson(payload),
			payload.traceDigest,
			signerId,
			signatureHex,
		],
	);
	await db.query(
		`UPDATE ${heads(db)} SET last_revision=$4,last_id=$5 WHERE tenant_id=$1 AND trace_id=$2 AND execution_id=$3`,
		[...keys, b.revision, id],
	);
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'r07-trace:' + id,
		topic: TOPIC,
		payload: { traceRecordId: id },
	});
	return {
		id,
		status: 'pending',
		revision: b.revision,
		eventDeduplicated: false,
		continuityBasisPoints: payload.metrics.continuityBasisPoints,
	};
}
function receiptFor(expected: TraceExportRequest, raw: unknown) {
	const receipt = Receipt.parse(raw);
	if (
		receipt.tenantId !== expected.tenantId ||
		receipt.traceId !== expected.traceId ||
		receipt.executionId !== expected.executionId ||
		receipt.revision !== expected.revision ||
		receipt.traceDigest !== expected.traceDigest ||
		receipt.eventKey !== expected.eventKey ||
		receipt.observedAtMs > Date.now() ||
		Date.now() - receipt.observedAtMs > 7 * 86400 * 1000
	)
		throw new Error('R07 trace export receipt scope or freshness mismatch.');
	return receipt;
}
export class OtelAttributionService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: TraceAuthority,
		private readonly exporter: TraceExporter | null,
	) {}
	async create(p: Principal, key: string, raw: unknown) {
		scope(p);
		const request = CreateOtelAttributionSchema.parse(raw);
		if (!(await this.authority.authorize(p, request, 'ingest'))) throw denied();
		const verified = await verifiedPayload(p, request, this.authority),
			id = hash({
				tenantId: p.tenantId,
				traceId: request.traceId,
				executionId: request.executionId,
				revision: request.revision,
			});
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f64.trace-ingest',
				idempotencyKey: key,
				request: { id, traceDigest: verified.payload.traceDigest },
			},
			async (db) => await persistTrace(db, p, id, verified),
		);
	}
	async getById(p: Principal, id: string) {
		scope(p);
		const row = await find(this.db, p.tenantId, hex.parse(id));
		if (!row || !(await this.authority.authorize(p, requestFrom(row.payload_json.batch), 'read')))
			return null;
		return {
			id: row.id,
			status: row.status,
			version: row.version,
			payload: row.payload_json,
			receipt: row.receipt_json,
		};
	}
	async latest(p: Principal, executionId: string, traceId: string) {
		scope(p);
		const h = (
			await this.db.query<HeadRow>(
				`SELECT last_revision,last_id FROM ${heads(this.db)} WHERE tenant_id=$1 AND execution_id=$2 AND trace_id=$3`,
				[p.tenantId, ref.parse(executionId), trace.parse(traceId)],
			)
		).rows[0];
		return h?.last_id ? await this.getById(p, h.last_id) : null;
	}
	async dispatch(p: Principal) {
		scope(p);
		if (!this.exporter) return { status: 'buffered' };
		const outbox = new PostgresNrj8nOutbox(this.db),
			claim = (await outbox.claim(p.tenantId, 1, 60, TOPIC))[0];
		if (!claim) return { status: 'empty' };
		const { traceRecordId } = z.object({ traceRecordId: hex }).strict().parse(claim.payload),
			row = await find(this.db, p.tenantId, traceRecordId);
		if (!row || row.status !== 'pending')
			throw new OtelAttributionError(
				409,
				'TRACE_EXPORT_STATE_CHANGED',
				'Trace snapshot unavailable for export.',
			);
		if (!(await this.authority.authorize(p, requestFrom(row.payload_json.batch), 'export'))) {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			throw denied();
		}
		const expected = {
			tenantId: p.tenantId,
			traceId: row.trace_id,
			executionId: row.execution_id,
			revision: row.revision,
			traceDigest: row.trace_digest,
			eventKey: claim.eventKey,
		};
		let receipt: ExportReceipt;
		try {
			const prior = await this.exporter.lookup(p, expected);
			receipt = receiptFor(
				expected,
				prior ?? (await this.exporter.send(p, expected, row.payload_json)),
			);
		} catch {
			await outbox.retry(p.tenantId, claim.id, claim.leaseId, 5);
			return { status: 'buffered_retry' };
		}
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f64.export-receipt',
				idempotencyKey: hash({ id: claim.id, leaseId: claim.leaseId }),
				request: { traceRecordId, receiptDigest: hash(receipt) },
			},
			async (db) => {
				const current = await find(db, p.tenantId, traceRecordId, true);
				if (!current || current.status !== 'pending')
					throw new OtelAttributionError(409, 'TRACE_EXPORT_STATE_CHANGED', 'Trace changed.');
				if (!(await new PostgresNrj8nOutbox(db).complete(p.tenantId, claim.id, claim.leaseId)))
					throw new OtelAttributionError(
						409,
						'TRACE_EXPORT_LEASE_LOST',
						'Trace export lease expired.',
					);
				await db.query(
					`UPDATE ${table(db)} SET status='exported_r07',receipt_json=$3::jsonb,version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, traceRecordId, canonicalNrj8nJson(receipt)],
				);
				return { id: traceRecordId, status: 'exported_r07', receiptId: receipt.receiptId };
			},
		);
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		scope(p);
		const input = UpdateOtelAttributionSchema.parse(raw),
			visible = await find(this.db, p.tenantId, hex.parse(id));
		if (
			!visible ||
			!(await this.authority.authorize(p, requestFrom(visible.payload_json.batch), 'archive'))
		)
			throw denied();
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f64.archive',
				idempotencyKey: key,
				request: { id, version: input.version },
			},
			async (db) => {
				const row = await find(db, p.tenantId, id, true);
				if (!row || row.version !== input.version || row.status !== 'exported_r07')
					throw new OtelAttributionError(
						409,
						'TRACE_EXPORT_STATE_CHANGED',
						'Only exported verified evidence may be archived.',
					);
				await db.query(
					`UPDATE ${table(db)} SET status='archived',version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id],
				);
				return { id, status: 'archived', version: row.version + 1 };
			},
		);
	}
	async remove(_p: Principal, _id: string): Promise<boolean> {
		throw new OtelAttributionError(
			409,
			'TRACE_HISTORY_IMMUTABLE',
			'Trace evidence cannot be deleted.',
		);
	}
}
export {
	computeAttribution,
	parseTraceparent,
	formatTraceparent,
	traceSigningBytes,
	verifySignedTrace,
	verifyCostReference,
	assertTraceRevision,
} from './r03-f64-trace-evidence';
export type {
	TraceBatchEvidence,
	TraceSpanEvidence,
	TraceCostEvidence,
	SignedTraceBatch,
	VerifiedCostEvidence,
} from './r03-f64-trace-evidence';
