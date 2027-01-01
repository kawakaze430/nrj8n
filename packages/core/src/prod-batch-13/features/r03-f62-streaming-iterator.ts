import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { createHash } from 'node:crypto';
import {
	streamBatches,
	type StreamBatch,
	type StreamMetrics,
	type StreamFormat,
} from './r03-f62-stream-engine';
export const STREAMING_ITERATOR_EVENT_TYPE =
	'com.kestrel.r03.streaming_large_file_parquet_csv_zero_oom_iterator.v1';
const Ref = z
		.string()
		.regex(/^[A-Za-z0-9_.:/-]{1,160}$/)
		.refine((v) => !v.includes('://')),
	Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Services = z.enum(['r01', 'r34', 'r43', 'r37']);
export const CreateStreamingIteratorSchema = z
	.object({
		workflowId: Ref,
		sourceRef: Ref,
		targetRef: Ref,
		downstreamService: Services,
		chunkSizeRows: z.number().int().min(1).max(256).default(256),
	})
	.strict();
export const UpdateStreamingIteratorSchema = z.object({ streamId: Hex }).strict();
export type CreateStreamingIteratorInput = z.input<typeof CreateStreamingIteratorSchema>;
export type UpdateStreamingIteratorInput = z.infer<typeof UpdateStreamingIteratorSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'create' | 'read' | 'execute';
type Descriptor = {
	tenantId: string;
	workflowId: string;
	sourceRef: string;
	sourceVersion: string;
	targetRef: string;
	targetVersion: string;
	region: string;
	format: StreamFormat | 'parquet';
	bytes: number;
	sha256: string;
	downstreamService: z.infer<typeof Services>;
};
type StreamRequest = Descriptor & { streamId: string; operationId: string };
type StageReceipt = {
	operationId: string;
	index: number;
	batchDigest: string;
	rowCount: number;
	staged: boolean;
};
type PublishReceipt = {
	tenantId: string;
	workflowId: string;
	streamId: string;
	operationId: string;
	sourceRef: string;
	sourceVersion: string;
	sourceDigest: string;
	targetRef: string;
	targetVersion: string;
	region: string;
	downstreamService: z.infer<typeof Services>;
	bytes: number;
	rows: number;
	batches: number;
	stagedManifestDigest: string;
	receiptId: string;
	published: boolean;
};
type Lookup =
	| { state: 'found'; receipt: PublishReceipt }
	| { state: 'absent' }
	| { state: 'unknown' };
export type StreamingAuthority = {
	authorize(p: Principal, workflowId: string, action: Action): Promise<boolean>;
	/** Resolve tenant-owned versioned references via real storage/region policy.
	 * Never fetch a caller-supplied URL, host or presigned bearer. */
	resolveDescriptor(
		p: Principal,
		input: z.infer<typeof CreateStreamingIteratorSchema>,
	): Promise<Descriptor | null>;
	openSource(
		p: Principal,
		request: StreamRequest,
		signal?: AbortSignal,
	): Promise<AsyncIterable<Uint8Array>>;
	/** Staging is invisible to downstream readers; idempotent by operationId and
	 * batch index. Publication requires complete source verification. */
	stage(
		p: Principal,
		request: StreamRequest,
		batch: StreamBatch,
		signal?: AbortSignal,
	): Promise<StageReceipt | null>;
	lookupPublication(p: Principal, request: StreamRequest): Promise<Lookup>;
	publish(
		p: Principal,
		request: StreamRequest,
		metrics: StreamMetrics,
		manifestDigest: string,
	): Promise<PublishReceipt | null>;
	/** Abandon partial stage only when publication is authoritatively absent.
	 * Must never delete a published artifact. */
	abortStage(p: Principal, request: StreamRequest): Promise<void>;
};
type Row = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	workflow_id: string;
	descriptor_json: Descriptor;
	descriptor_digest: string;
	chunk_rows: number;
	status: 'pending' | 'published';
	version: number;
	receipt_json: PublishReceipt | null;
	peak_process_rss_bytes: string | number | null;
};
export type StreamingIteratorPayload = { workflowId: string; sourceRef: string; targetRef: string };
export class StreamingIteratorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'StreamingIteratorError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new StreamingIteratorError(status, code, message);
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_streaming_file_iterators_f62');
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
async function access(a: StreamingAuthority, p: Principal, workflowId: string, action: Action) {
	scope(p);
	if (!(await a.authorize(p, workflowId, action)))
		throw fail('STREAM_FORBIDDEN', 'Stream access denied.', 403);
}
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		(
			await db.query<Row>(
				`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
function descriptorMatches(
	p: Principal,
	input: z.infer<typeof CreateStreamingIteratorSchema>,
	d: Descriptor | null,
): d is Descriptor {
	return (
		!!d &&
		d.tenantId === p.tenantId &&
		d.workflowId === input.workflowId &&
		d.sourceRef === input.sourceRef &&
		d.targetRef === input.targetRef &&
		d.downstreamService === input.downstreamService &&
		[d.sourceVersion, d.targetVersion, d.region].every((x) => Ref.safeParse(x).success) &&
		Number.isSafeInteger(d.bytes) &&
		d.bytes >= 0 &&
		d.bytes <= 1000000000000 &&
		Hex.safeParse(d.sha256).success
	);
}
function normalizeDescriptor(d: Descriptor): Descriptor {
	return {
		tenantId: d.tenantId,
		workflowId: d.workflowId,
		sourceRef: d.sourceRef,
		sourceVersion: d.sourceVersion,
		targetRef: d.targetRef,
		targetVersion: d.targetVersion,
		region: d.region,
		format: d.format,
		bytes: d.bytes,
		sha256: d.sha256,
		downstreamService: d.downstreamService,
	};
}
function dto(row: Row) {
	const r = row.receipt_json;
	return {
		id: row.id,
		workflowId: row.workflow_id,
		sourceRef: row.descriptor_json.sourceRef,
		sourceVersion: row.descriptor_json.sourceVersion,
		targetRef: row.descriptor_json.targetRef,
		downstreamService: row.descriptor_json.downstreamService,
		status: row.status,
		version: row.version,
		bytes: r?.bytes ?? null,
		rows: r?.rows ?? null,
		batches: r?.batches ?? null,
		receiptId: r?.receiptId ?? null,
		peakProcessRssBytes:
			row.peak_process_rss_bytes === null ? null : Number(row.peak_process_rss_bytes),
	};
}
function requestFor(row: Row): StreamRequest {
	return { ...row.descriptor_json, streamId: row.id, operationId: hash(['f62-stream', row.id]) };
}
function verifiedStage(request: StreamRequest, batch: StreamBatch, r: StageReceipt | null) {
	return (
		!!r &&
		Object.is(r.staged, true) &&
		r.operationId === request.operationId &&
		r.index === batch.index &&
		r.batchDigest === batch.digest &&
		r.rowCount === batch.rows.length
	);
}
function verifiedPublication(
	request: StreamRequest,
	r: PublishReceipt | null,
): r is PublishReceipt {
	if (
		!r ||
		!Object.is(r.published, true) ||
		!Number.isSafeInteger(r.rows) ||
		r.rows < 0 ||
		!Number.isSafeInteger(r.batches) ||
		r.batches < 0 ||
		!Ref.safeParse(r.receiptId).success ||
		!Hex.safeParse(r.stagedManifestDigest).success
	)
		return false;
	return (
		r.tenantId === request.tenantId &&
		r.workflowId === request.workflowId &&
		r.streamId === request.streamId &&
		r.operationId === request.operationId &&
		r.sourceRef === request.sourceRef &&
		r.sourceVersion === request.sourceVersion &&
		r.sourceDigest === request.sha256 &&
		r.targetRef === request.targetRef &&
		r.targetVersion === request.targetVersion &&
		r.region === request.region &&
		r.downstreamService === request.downstreamService &&
		r.bytes === request.bytes
	);
}
function receiptMatchesMetrics(r: PublishReceipt, m: StreamMetrics, manifest: string) {
	return r.rows === m.rows && r.batches === m.batches && r.stagedManifestDigest === manifest;
}
export class StreamingIteratorService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: StreamingAuthority,
	) {}
	async create(p: Principal, key: string, raw: CreateStreamingIteratorInput) {
		const input = CreateStreamingIteratorSchema.parse(raw);
		await access(this.authority, p, input.workflowId, 'create');
		const d = await this.authority.resolveDescriptor(p, input);
		if (!descriptorMatches(p, input, d))
			throw fail(
				'STREAM_SOURCE_UNVERIFIED',
				'Versioned source or target authorization unavailable.',
				403,
			);
		if (!['csv', 'jsonl'].includes(d.format))
			throw fail(
				'STREAM_FORMAT_UNAVAILABLE',
				'Native streaming Parquet adapter is not configured.',
				503,
			);
		const descriptor = normalizeDescriptor(d);
		const digest = hash(descriptor),
			id = hash(['f62-job', p.tenantId, p.actorId, key]);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f62.create',
				idempotencyKey: key,
				request: { ...input, descriptorDigest: digest },
			},
			async (db) => {
				await db.query(
					`INSERT INTO ${table(db)}(id,tenant_id,workflow_id,descriptor_json,descriptor_digest,chunk_rows,status) VALUES($1,$2,$3,$4::jsonb,$5,$6,'pending')`,
					[
						id,
						p.tenantId,
						input.workflowId,
						JSON.stringify(descriptor),
						digest,
						input.chunkSizeRows,
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: id,
					topic: 'nrj8n.stream.execute',
					payload: { id },
				});
				return { id };
			},
		);
		return dto(await this.required(p, id, 'read'));
	}
	async getById(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) return null;
		await access(this.authority, p, row.workflow_id, 'read');
		return dto(row);
	}
	/** Consumer feeds bounded staged batches and awaits every write. No public
	 * output is committed before verifying the entire pinned object's size/hash.
	 * The adapter must keep stage hidden and deduplicate exact batch index/digest. */
	async update(p: Principal, raw: UpdateStreamingIteratorInput, signal?: AbortSignal) {
		const { streamId } = UpdateStreamingIteratorSchema.parse(raw),
			row = await this.required(p, streamId, 'execute');
		if (row.status === 'published') return dto(row);
		const req = requestFor(row);
		const live = await this.authority.resolveDescriptor(p, {
			workflowId: req.workflowId,
			sourceRef: req.sourceRef,
			targetRef: req.targetRef,
			downstreamService: req.downstreamService,
			chunkSizeRows: row.chunk_rows,
		});
		if (!live || hash(normalizeDescriptor(live)) !== row.descriptor_digest)
			throw fail(
				'STREAM_DESCRIPTOR_CHANGED',
				'Pinned storage or region authorization changed.',
				403,
			);
		const observed = await this.authority.lookupPublication(p, req);
		if (observed.state === 'unknown')
			throw fail(
				'STREAM_PUBLICATION_UNKNOWN',
				'Publication state unknown; refusing blind replay.',
				503,
			);
		let receipt: PublishReceipt | null,
			peak: number | null = null;
		if (observed.state === 'found') receipt = observed.receipt;
		else {
			if (req.format !== 'csv' && req.format !== 'jsonl')
				throw fail(
					'STREAM_FORMAT_UNAVAILABLE',
					'Native streaming Parquet adapter is not configured.',
					503,
				);
			const source = await this.authority.openSource(p, req, signal);
			let manifest = hash(['f62-stage', req.operationId]);
			try {
				const metrics = await streamBatches(
					source,
					req.format,
					req.bytes,
					req.sha256,
					row.chunk_rows,
					async (batch) => {
						const staged = await this.authority.stage(p, req, batch, signal);
						if (!verifiedStage(req, batch, staged))
							throw fail('STREAM_STAGE_UNCONFIRMED', 'Staged batch receipt did not match.', 503);
						manifest = hash([manifest, batch.index, batch.digest, batch.rows.length]);
					},
					signal,
				);
				peak = metrics.peakProcessRssBytes;
				receipt = await this.authority.publish(p, req, metrics, manifest);
				if (
					!verifiedPublication(req, receipt) ||
					!receiptMatchesMetrics(receipt, metrics, manifest)
				)
					throw fail(
						'STREAM_PUBLICATION_UNCONFIRMED',
						'Final publication receipt did not match verified stream.',
						503,
					);
			} catch (error) {
				const lookup = await this.authority.lookupPublication(p, req);
				if (lookup.state === 'absent') await this.authority.abortStage(p, req);
				throw error;
			}
		}
		if (!verifiedPublication(req, receipt))
			throw fail('STREAM_PUBLICATION_UNCONFIRMED', 'Final publication receipt unavailable.', 503);
		const digest = hash(receipt);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f62.complete',
				idempotencyKey: row.id,
				request: { id: row.id, receiptDigest: digest },
			},
			async (db) => {
				const locked = await read(db, p, row.id, true);
				if (!locked) throw Error('Stream missing.');
				if (locked.status === 'published') {
					if (!locked.receipt_json || hash(locked.receipt_json) !== digest)
						throw fail('STREAM_RECEIPT_CONFLICT', 'Publication receipt changed.');
					return { id: row.id };
				}
				await db.query(
					`UPDATE ${table(db)} SET status='published',receipt_json=$3::jsonb,peak_process_rss_bytes=$4,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, row.id, JSON.stringify(receipt), peak],
				);
				return { id: row.id };
			},
		);
		return dto(await this.required(p, row.id, 'read'));
	}
	async dispatch(p: Principal, signal?: AbortSignal) {
		scope(p);
		const box = new PostgresNrj8nOutbox(this.db),
			[evt] = await box.claim(p.tenantId, 1, 300, 'nrj8n.stream.execute');
		if (!evt) return null;
		try {
			const { id } = z.object({ id: Hex }).strict().parse(evt.payload),
				result = await this.update(p, { streamId: id }, signal);
			if (!(await box.complete(p.tenantId, evt.id, evt.leaseId)))
				throw fail('STREAM_LEASE_LOST', 'Worker lease expired.');
			return result;
		} catch (error) {
			await box.retry(p.tenantId, evt.id, evt.leaseId, 5);
			throw error;
		}
	}
	private async required(p: Principal, id: string, action: Action) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) throw fail('STREAM_NOT_FOUND', 'Stream not found.', 404);
		await access(this.authority, p, row.workflow_id, action);
		return row;
	}
}
