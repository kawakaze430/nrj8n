import { createHash, randomUUID, type KeyObject } from 'node:crypto';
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
	SHADOW_SAMPLE_SIZE,
	aggregateShadowPairs,
	shadowOperationId,
	verifyShadowReceipt,
	type ShadowCase,
	type ShadowContext,
	type ShadowPair,
	type ShadowReceipt,
} from './r03-f46-shadow-evidence';

export const SHADOW_EVAL_EVENT_TYPE =
	'com.kestrel.r03.shadow_mode_production_replay_prompt_model_eval_diff.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Id = z.string().uuid();
const Metrics = z
	.object({
		latencyMs: z.number().int().min(0).max(3600000),
		costMicros: z.number().int().min(0).max(1000000000000),
		tokens: z.number().int().min(0).max(100000000),
		jsonValid: z.boolean(),
		qualityBps: z.number().int().min(0).max(10000),
	})
	.strict();
const Capture = z
	.object({ eventId: Ref, captureDigest: Hex, inputRef: Ref, baseline: Metrics })
	.strict();
export const CreateShadowEvalSchema = z
	.object({
		workflowId: Ref,
		candidateRevision: Ref,
		passThresholdBps: z.number().int().min(5000).max(10000).default(9500),
	})
	.strict();
export const UpdateShadowEvalSchema = z
	.object({
		version: z.number().int().positive(),
		action: z.enum(['promote', 'reject']),
	})
	.strict();
const Snapshot = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		baselineRevision: Ref,
		candidateRevision: Ref,
		snapshotId: Ref,
		cases: z.array(Capture).length(SHADOW_SAMPLE_SIZE),
	})
	.strict();
export type ShadowSnapshot = z.infer<typeof Snapshot>;
export type CreateShadowEvalInput = z.input<typeof CreateShadowEvalSchema>;
export type UpdateShadowEvalInput = z.infer<typeof UpdateShadowEvalSchema>;
type Principal = { tenantId: string; actorId: string };
type Summary = ReturnType<typeof aggregateShadowPairs>;
type RunRow = Record<string, unknown> & {
	id: string;
	workflow_id: string;
	baseline_revision: string;
	candidate_revision: string;
	snapshot_digest: string;
	pass_threshold_bps: number;
	status:
		| 'running'
		| 'evaluated'
		| 'promotion_requested'
		| 'promotion_queued'
		| 'promoted'
		| 'rejected';
	version: number;
	summary_json: Summary | null;
	promotion_digest: string | null;
	promotion_requested_by: string | null;
	promotion_operation_ref: string | null;
	promotion_evidence_digest: string | null;
	canonical_promotion_id: string | null;
	canonical_receipt_json: ShadowCanonicalQueueReceipt | ShadowCanonicalStatusReceipt | null;
};
type CaseRow = Record<string, unknown> & {
	event_id: string;
	capture_json: ShadowCase;
	receipt_json: ShadowReceipt | null;
	receipt_signature: string | null;
	receipt_digest: string | null;
};
type SignedReceipt = { receipt: ShadowReceipt; signature: string };
type Lookup = { state: 'absent' | 'unknown' } | ({ state: 'complete' } & SignedReceipt);
export const ShadowPromotionEvidenceSchema = z
	.object({
		runId: Ref,
		evidenceDigest: Hex,
		snapshotDigest: Hex,
		baselineRevision: Hex,
		candidateRevision: Hex,
		summaryDigest: Hex,
	})
	.strict();
export type ShadowPromotionEvidence = z.infer<typeof ShadowPromotionEvidenceSchema>;
export const ShadowPromotionEvidenceReadSchema = z
	.object({
		principal: z.object({ tenantId: Ref, actorId: Ref }).strict(),
		scope: z.object({ workspaceId: Ref, workflowId: Ref }).strict(),
		request: ShadowPromotionEvidenceSchema,
	})
	.strict();
export const ShadowMeasuredEvidenceSchema = ShadowPromotionEvidenceSchema.extend({
	sampleCount: z.literal(1000),
	externalWrites: z.literal(0),
	passRateBps: z.number().int().min(5000).max(10000),
	passThresholdBps: z.number().int().min(5000).max(10000),
	promotionEligible: z.literal(true),
}).strict();
export type ShadowMeasuredEvidence = z.infer<typeof ShadowMeasuredEvidenceSchema>;
export const ShadowCanonicalQueueSchema = z
	.object({
		promotionId: Ref,
		operationRef: Ref,
		revisionDigest: Hex,
		shadowEvidenceDigest: Hex,
		status: z.literal('queued'),
	})
	.strict();
export type ShadowCanonicalQueueReceipt = z.infer<typeof ShadowCanonicalQueueSchema>;
export const ShadowCanonicalStatusSchema = z
	.object({
		promotionId: Ref,
		operationRef: Ref,
		revisionDigest: Hex,
		expectedActiveDigest: Hex,
		environment: z.literal('production'),
		action: z.literal('promote'),
		status: z.enum(['queued', 'applied']),
		receiptDigest: Hex.nullable(),
		currentActiveDigest: Hex.nullable(),
		pendingPromotionId: Ref.nullable(),
		shadowEvidenceDigest: Hex,
	})
	.strict();
export type ShadowCanonicalStatusReceipt = z.infer<typeof ShadowCanonicalStatusSchema>;
export type ShadowCanonicalPromotionRequest = {
	workflowId: string;
	operationRef: string;
	shadow: ShadowPromotionEvidence;
	summary: Summary;
};
export interface ShadowCanonicalPromotionAuthority {
	queue(
		p: Principal,
		request: ShadowCanonicalPromotionRequest,
	): Promise<ShadowCanonicalQueueReceipt>;
	status(
		p: Principal,
		request: ShadowCanonicalPromotionRequest,
		promotionId: string,
	): Promise<ShadowCanonicalStatusReceipt>;
}
const PromotionTopic = 'nrj8n.f46.canonical-promotion';

export interface ShadowEvalAuthority {
	readonly canonicalPromotion?: ShadowCanonicalPromotionAuthority;
	authorize(
		p: Principal,
		workflowId: string,
		action: 'create' | 'read' | 'replay' | 'promote' | 'reject',
	): Promise<boolean>;
	/** R38/F41 source adapter: exactly the latest 1,000 distinct real production
	 * captures, tenant/workflow/revision scoped, DLP-filtered opaque input refs
	 * and independently recorded baseline metrics. No caller-selected samples. */
	readSnapshot(
		p: Principal,
		workflowId: string,
		candidateRevision: string,
		idempotencyKey?: string,
	): Promise<ShadowSnapshot | null>;
	/** Runtime must guarantee stable operation-key idempotency. Unknown state
	 * cannot be blindly retried. Never supply production credentials/network
	 * write access; authenticate signed sandbox and R38 metric receipts. */
	lookup(p: Principal, c: ShadowContext): Promise<Lookup>;
	execute(
		p: Principal,
		c: ShadowContext,
		inputRef: string,
		policy: { mode: 'shadow'; network: 'deny-external-writes'; credentials: 'stub-only' },
	): Promise<SignedReceipt>;
	resolveSigner(p: Principal, keyId: string): Promise<KeyObject | null>;
	/** Native F05 adapter only: DB-only CAS against active baseline and exact
	 * immutable candidate, same transaction as promotion evidence. */
	promote(
		db: SqlQueryExecutor,
		p: Principal,
		request: {
			workflowId: string;
			baselineRevision: string;
			candidateRevision: string;
			evidenceDigest: string;
		},
	): Promise<{ previousRevision: string; activeRevision: string; evidenceDigest: string }>;
}
export class ShadowEvalError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'ShadowEvalError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new ShadowEvalError(status, code, message);
const runTable = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_shadow_runs_f46');
const caseTable = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_shadow_cases_f46');
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
async function readRun(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const row = (
		await db.query<RunRow>(
			`SELECT * FROM ${runTable(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
			[p.tenantId, id],
		)
	).rows[0];
	if (!row) throw fail('SHADOW_NOT_FOUND', 'Shadow run not found.', 404);
	return row;
}
function dto(row: RunRow) {
	return {
		id: row.id,
		workflowId: row.workflow_id,
		baselineRevision: row.baseline_revision,
		candidateRevision: row.candidate_revision,
		status: row.status,
		version: row.version,
		summary: row.summary_json,
		promotionDigest: row.promotion_digest,
		promotion: row.promotion_operation_ref
			? {
					operationRef: row.promotion_operation_ref,
					promotionId: row.canonical_promotion_id,
					evidenceDigest: row.promotion_evidence_digest,
					receipt: row.canonical_receipt_json,
				}
			: null,
		snapshotDigest: row.snapshot_digest,
	};
}

function eligible(r: RunRow) {
	return (
		r.summary_json?.promotionEligible === true &&
		r.summary_json.externalWrites === 0 &&
		r.summary_json.sampleCount === SHADOW_SAMPLE_SIZE &&
		r.summary_json.passRateBps >= r.pass_threshold_bps
	);
}
function promotionEvidenceDigest(r: RunRow) {
	return hash({
		snapshotDigest: r.snapshot_digest,
		summary: r.summary_json,
		baseline: r.baseline_revision,
		candidate: r.candidate_revision,
	});
}
function shadowEvidence(r: RunRow): ShadowPromotionEvidence {
	if (!eligible(r) || !r.summary_json)
		throw fail(
			'SHADOW_PROMOTION_DENIED',
			'Complete side-effect-free evaluation threshold not met.',
		);
	return ShadowPromotionEvidenceSchema.parse({
		runId: r.id,
		evidenceDigest: promotionEvidenceDigest(r),
		snapshotDigest: r.snapshot_digest,
		baselineRevision: r.baseline_revision,
		candidateRevision: r.candidate_revision,
		summaryDigest: hash(r.summary_json),
	});
}
function promotionRequest(r: RunRow): ShadowCanonicalPromotionRequest {
	const shadow = shadowEvidence(r);
	if (
		!r.promotion_operation_ref ||
		!r.summary_json ||
		r.promotion_evidence_digest !== shadow.evidenceDigest
	)
		throw fail('SHADOW_PROMOTION_CONFLICT', 'Canonical promotion intent changed.');
	return {
		workflowId: r.workflow_id,
		operationRef: r.promotion_operation_ref,
		shadow,
		summary: r.summary_json,
	};
}
function validateQueue(q: ShadowCanonicalQueueReceipt, r: ShadowCanonicalPromotionRequest) {
	ShadowCanonicalQueueSchema.parse(q);
	if (
		q.operationRef !== r.operationRef ||
		q.revisionDigest !== r.shadow.candidateRevision ||
		q.shadowEvidenceDigest !== r.shadow.evidenceDigest
	)
		throw fail('SHADOW_PROMOTION_RECEIPT_INVALID', 'Canonical queue receipt mismatch.');
	return q;
}
function validateStatus(
	q: ShadowCanonicalStatusReceipt,
	r: ShadowCanonicalPromotionRequest,
	id: string,
) {
	ShadowCanonicalStatusSchema.parse(q);
	if (
		q.promotionId !== id ||
		q.operationRef !== r.operationRef ||
		q.revisionDigest !== r.shadow.candidateRevision ||
		q.expectedActiveDigest !== r.shadow.baselineRevision ||
		q.shadowEvidenceDigest !== r.shadow.evidenceDigest ||
		(q.status === 'applied') !== (q.receiptDigest !== null)
	)
		throw fail('SHADOW_PROMOTION_RECEIPT_INVALID', 'Canonical applied status receipt mismatch.');
	return q;
}

export class ShadowEvalService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: ShadowEvalAuthority,
	) {}
	private async authorize(
		p: Principal,
		workflowId: string,
		action: 'create' | 'read' | 'replay' | 'promote' | 'reject',
	) {
		Ref.parse(p.tenantId);
		Ref.parse(p.actorId);
		if (!Object.is(await this.authority.authorize(p, workflowId, action), true))
			throw fail('SHADOW_ACCESS_DENIED', 'Shadow workflow access denied.', 403);
	}
	async create(p: Principal, key: string, raw: unknown) {
		const input = CreateShadowEvalSchema.parse(raw);
		if (!key.trim() || Buffer.byteLength(key, 'utf8') > 255 || key.includes('\0'))
			throw fail('SHADOW_KEY_INVALID', 'Invalid idempotency key.', 400);
		await this.authorize(p, input.workflowId, 'create');
		const snapshot = Snapshot.parse(
			await this.authority.readSnapshot(p, input.workflowId, input.candidateRevision, key),
		);
		if (
			snapshot.tenantId !== p.tenantId ||
			snapshot.workflowId !== input.workflowId ||
			snapshot.candidateRevision !== input.candidateRevision ||
			snapshot.baselineRevision === snapshot.candidateRevision ||
			new Set(snapshot.cases.map((c) => c.eventId)).size !== SHADOW_SAMPLE_SIZE
		) {
			throw fail(
				'SHADOW_SNAPSHOT_INVALID',
				'Production capture scope, revision or sample invalid.',
			);
		}
		const sorted = [...snapshot.cases].sort((a, b) =>
			a.eventId < b.eventId ? -1 : a.eventId > b.eventId ? 1 : 0,
		);
		const snapshotDigest = hash({ ...snapshot, cases: sorted });
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f46.create',
				idempotencyKey: key,
				request: { ...input, snapshotDigest },
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${runTable(db)}(id,tenant_id,workflow_id,baseline_revision,candidate_revision,snapshot_digest,pass_threshold_bps,status)
			 VALUES($1,$2,$3,$4,$5,$6,$7,'running')`,
					[
						id,
						p.tenantId,
						input.workflowId,
						snapshot.baselineRevision,
						snapshot.candidateRevision,
						snapshotDigest,
						input.passThresholdBps,
					],
				);
				const created = await db.query(
					`INSERT INTO ${caseTable(db)}(tenant_id,run_id,event_id,capture_json)
			 SELECT $1,$2,entry->>'eventId',entry FROM jsonb_array_elements($3::jsonb) AS entry RETURNING event_id`,
					[p.tenantId, id, canonicalNrj8nJson(sorted)],
				);
				if (created.rowCount !== SHADOW_SAMPLE_SIZE)
					throw fail('SHADOW_SNAPSHOT_INVALID', 'Incomplete durable sample.');
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F46',
					entityId: id,
					action: 'capture',
					latencyMs: 0,
				});
				return { id, snapshotDigest, cases: SHADOW_SAMPLE_SIZE };
			},
		);
	}
	async getById(p: Principal, id: string) {
		Id.parse(id);
		const row = await readRun(this.db, p, id);
		await this.authorize(p, row.workflow_id, 'read');
		const count = (
			await this.db.query<{ completed: string }>(
				`SELECT count(*) FILTER (WHERE receipt_json IS NOT NULL)::text AS completed FROM ${caseTable(this.db)} WHERE tenant_id=$1 AND run_id=$2`,
				[p.tenantId, id],
			)
		).rows[0];
		return { ...dto(row), completed: Number(count?.completed ?? 0) };
	}
	/** Bounded, durable leases are separate from remote execution. Receipt lookup
	 * recovers worker loss; the idempotent execution provider must never replay
	 * an uncertain operation with production write privileges. */
	async processBatch(p: Principal, id: string, limit = 25) {
		Id.parse(id);
		if (!Number.isInteger(limit) || limit < 1 || limit > 100)
			throw fail('SHADOW_BATCH_INVALID', 'Invalid replay batch size.', 400);
		const run = await readRun(this.db, p, id);
		await this.authorize(p, run.workflow_id, 'replay');
		if (run.status !== 'running') return { processed: 0, unresolved: 0 };
		const lease = randomUUID();
		const claimed = await this.db.query<CaseRow>(
			`WITH next AS (SELECT event_id FROM ${caseTable(this.db)} WHERE tenant_id=$1 AND run_id=$2 AND receipt_json IS NULL
				AND (lease_until IS NULL OR lease_until<=clock_timestamp()) ORDER BY event_id LIMIT $3 FOR UPDATE SKIP LOCKED)
			 UPDATE ${caseTable(this.db)} AS item SET lease_id=$4,lease_until=clock_timestamp()+interval '5 minutes'
			 FROM next WHERE item.tenant_id=$1 AND item.run_id=$2 AND item.event_id=next.event_id RETURNING item.*`,
			[p.tenantId, id, limit, lease],
		);
		const tally = { processed: 0, unresolved: 0 };
		for (const item of claimed.rows) {
			const seed = {
				tenantId: p.tenantId,
				workflowId: run.workflow_id,
				baselineRevision: run.baseline_revision,
				candidateRevision: run.candidate_revision,
				runId: id,
				eventId: item.event_id,
				captureDigest: item.capture_json.captureDigest,
			};
			const context: ShadowContext = { ...seed, operationId: shadowOperationId(seed) };
			try {
				const lookup = await this.authority.lookup(p, context);
				if (lookup.state !== 'absent' && lookup.state !== 'complete') {
					tally.unresolved++;
					continue;
				}
				const measured =
					lookup.state === 'complete'
						? lookup
						: await this.authority.execute(p, context, item.capture_json.inputRef, {
								mode: 'shadow',
								network: 'deny-external-writes',
								credentials: 'stub-only',
							});
				const signer = await this.authority.resolveSigner(p, measured.receipt.signerKeyId);
				if (!signer)
					throw fail('SHADOW_SIGNER_UNAVAILABLE', 'Sandbox evidence signer unavailable.', 503);
				verifyShadowReceipt(measured.receipt, context, measured.signature, signer);
				const receiptDigest = hash({ receipt: measured.receipt, signature: measured.signature });
				const stored = await this.db.query(
					`UPDATE ${caseTable(this.db)} SET receipt_json=$5::jsonb,receipt_signature=$6,receipt_digest=$7,lease_id=NULL,lease_until=NULL
				 WHERE tenant_id=$1 AND run_id=$2 AND event_id=$3 AND lease_id=$4 AND lease_until>clock_timestamp() AND receipt_json IS NULL RETURNING event_id`,
					[
						p.tenantId,
						id,
						item.event_id,
						lease,
						canonicalNrj8nJson(measured.receipt),
						measured.signature,
						receiptDigest,
					],
				);
				if (stored.rowCount === 1) tally.processed++;
				else tally.unresolved++;
			} catch {
				tally.unresolved++;
			}
		}
		return tally;
	}
	async listCases(p: Principal, id: string, after = '', limit = 50) {
		Id.parse(id);
		if (after) Ref.parse(after);
		if (!Number.isInteger(limit) || limit < 1 || limit > 100)
			throw fail('SHADOW_PAGE_INVALID', 'Invalid case page.', 400);
		const run = await readRun(this.db, p, id);
		await this.authorize(p, run.workflow_id, 'read');
		const rows = await this.db.query<CaseRow>(
			`SELECT event_id,capture_json,receipt_json,receipt_digest FROM ${caseTable(this.db)} WHERE tenant_id=$1 AND run_id=$2 AND event_id>$3 ORDER BY event_id LIMIT $4`,
			[p.tenantId, id, after, limit],
		);
		return rows.rows.map((r) => ({
			eventId: r.event_id,
			baseline: r.capture_json.baseline,
			candidate: r.receipt_json?.metrics ?? null,
			externalWrites: r.receipt_json?.externalWrites ?? null,
			blockedWrites: r.receipt_json?.blockedWrites ?? null,
			receiptDigest: r.receipt_digest,
		}));
	}
	private async measure(p: Principal, run: RunRow) {
		const id = run.id;
		const rows = await this.db.query<CaseRow>(
			`SELECT event_id,capture_json,receipt_json,receipt_signature,receipt_digest FROM ${caseTable(this.db)} WHERE tenant_id=$1 AND run_id=$2 ORDER BY event_id`,
			[p.tenantId, id],
		);
		const pairs: ShadowPair[] = [],
			keys = new Map<string, KeyObject>();
		for (const r of rows.rows) {
			if (!r.receipt_json || !r.receipt_signature || !r.receipt_digest)
				throw fail('SHADOW_INCOMPLETE', 'All 1,000 measured receipts are required.');
			const receipt = r.receipt_json,
				seed = {
					tenantId: p.tenantId,
					workflowId: run.workflow_id,
					baselineRevision: run.baseline_revision,
					candidateRevision: run.candidate_revision,
					runId: id,
					eventId: r.event_id,
					captureDigest: r.capture_json.captureDigest,
				};
			let signer = keys.get(receipt.signerKeyId);
			if (!signer) {
				const resolved = await this.authority.resolveSigner(p, receipt.signerKeyId);
				if (!resolved)
					throw fail('SHADOW_SIGNER_UNAVAILABLE', 'Sandbox evidence signer unavailable.', 503);
				keys.set(receipt.signerKeyId, resolved);
				signer = resolved;
			}
			verifyShadowReceipt(
				receipt,
				{ ...seed, operationId: shadowOperationId(seed) },
				r.receipt_signature,
				signer,
			);
			if (hash({ receipt, signature: r.receipt_signature }) !== r.receipt_digest)
				throw fail('SHADOW_RECEIPT_CHANGED', 'Stored receipt evidence changed.');
			pairs.push({
				eventId: r.event_id,
				baseline: r.capture_json.baseline,
				candidate: receipt.metrics,
				externalWrites: receipt.externalWrites,
				blockedWrites: receipt.blockedWrites,
				receiptDigest: r.receipt_digest,
			});
		}
		const summary = aggregateShadowPairs(pairs, run.pass_threshold_bps);
		return { rows, summary };
	}

	async finalize(p: Principal, id: string) {
		Id.parse(id);
		const run = await readRun(this.db, p, id);
		await this.authorize(p, run.workflow_id, 'replay');
		if (run.status !== 'running') return dto(run);
		const { rows, summary } = await this.measure(p, run);
		await this.coordinator.execute(
			{
				...p,
				operation: 'f46.finalize',
				idempotencyKey: id,
				request: {
					id,
					snapshotDigest: run.snapshot_digest,
					evidenceDigest: summary.evidenceDigest,
				},
			},
			async (db) => {
				const current = await readRun(db, p, id, true);
				if (current.status !== 'running') return { id };
				// Completed cases are immutable in PostgreSQL. Recheck the exact
				// receipt digest inventory before committing the signed aggregate.
				const latest = await db.query<{ event_id: string; receipt_digest: string }>(
					`SELECT event_id,receipt_digest FROM ${caseTable(db)} WHERE tenant_id=$1 AND run_id=$2 ORDER BY event_id`,
					[p.tenantId, id],
				);
				if (
					hash(latest.rows.map((r) => [r.event_id, r.receipt_digest])) !==
					hash(rows.rows.map((r) => [r.event_id, r.receipt_digest]))
				)
					throw fail('SHADOW_RECEIPT_CHANGED', 'Receipt inventory changed.');
				await db.query(
					`UPDATE ${runTable(db)} SET status='evaluated',version=version+1,summary_json=$3::jsonb WHERE tenant_id=$1 AND id=$2 AND status='running'`,
					[p.tenantId, id, canonicalNrj8nJson(summary)],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F46',
					entityId: id,
					action: 'evaluate',
					latencyMs: 0,
				});
				return { id };
			},
		);
		return dto(await readRun(this.db, p, id));
	}
	async update(p: Principal, id: string, key: string, raw: unknown) {
		Id.parse(id);
		const input = UpdateShadowEvalSchema.parse(raw),
			run = await readRun(this.db, p, id);
		await this.authorize(p, run.workflow_id, input.action);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f46.resolve',
				idempotencyKey: key,
				request: { id, ...input },
			},
			async (db) => {
				const current = await readRun(db, p, id, true);
				if (
					current.status !== 'evaluated' ||
					current.version !== input.version ||
					!current.summary_json
				)
					throw fail('SHADOW_VERSION_CONFLICT', 'Evaluation is incomplete, terminal or changed.');
				const evidenceDigest = promotionEvidenceDigest(current);
				let promotionDigest: string | null = null;
				if (input.action === 'promote') {
					if (!eligible(current))
						throw fail(
							'SHADOW_PROMOTION_DENIED',
							'Complete side-effect-free evaluation threshold not met.',
						);
					if (this.authority.canonicalPromotion) {
						// Durable intent only. Actual F05 registration runs outside this
						// transaction; queued or requested is never reported as deployed.
						const started = Date.now(),
							operationRef = 'f46-promotion:' + hash([p.tenantId, p.actorId, id, evidenceDigest]);
						await db.query(
							`UPDATE ${runTable(db)} SET status='promotion_requested',version=version+1,promotion_requested_by=$3,promotion_operation_ref=$4,promotion_evidence_digest=$5 WHERE tenant_id=$1 AND id=$2 AND status='evaluated' AND version=$6`,
							[p.tenantId, id, p.actorId, operationRef, evidenceDigest, input.version],
						);
						await new PostgresNrj8nOutbox(db).enqueue({
							tenantId: p.tenantId,
							eventKey: operationRef,
							topic: PromotionTopic,
							payload: { id },
						});
						await new PostgresUsageLedgerRepository(db).append({
							tenantId: p.tenantId,
							actorId: p.actorId,
							featureId: 'R03-F46',
							entityId: id,
							action: 'canonical_promotion_requested',
							latencyMs: Math.max(0, Date.now() - started),
						});
						return {
							id,
							status: 'promotion_requested' as const,
							evidenceDigest,
							promotionDigest: null,
						};
					}
					const receipt = await this.authority.promote(db, p, {
						workflowId: current.workflow_id,
						baselineRevision: current.baseline_revision,
						candidateRevision: current.candidate_revision,
						evidenceDigest,
					});
					if (
						receipt.previousRevision !== current.baseline_revision ||
						receipt.activeRevision !== current.candidate_revision ||
						receipt.evidenceDigest !== evidenceDigest
					)
						throw fail(
							'SHADOW_PROMOTION_RECEIPT_INVALID',
							'Canonical revision CAS receipt mismatch.',
						);
					promotionDigest = hash(receipt);
				}
				const status = input.action === 'promote' ? 'promoted' : 'rejected';
				await db.query(
					`UPDATE ${runTable(db)} SET status=$3,version=version+1,promotion_digest=$4 WHERE tenant_id=$1 AND id=$2 AND status='evaluated' AND version=$5`,
					[p.tenantId, id, status, promotionDigest, input.version],
				);
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: p.tenantId,
					actorId: p.actorId,
					featureId: 'R03-F46',
					entityId: id,
					action: input.action,
					latencyMs: 0,
				});
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f46:' + id + ':' + status,
					topic: SHADOW_EVAL_EVENT_TYPE,
					payload: { id, workflowId: current.workflow_id, status, evidenceDigest, promotionDigest },
				});
				return { id, status, evidenceDigest, promotionDigest };
			},
		);
	}

	/** F05 independently requests exact durable evaluation evidence at queue
	 * and again before actual deployment. Never accept a client pass flag. */
	async readPromotionEvidence(
		p: Principal,
		workflowId: string,
		raw: unknown,
	): Promise<ShadowMeasuredEvidence> {
		const request = ShadowPromotionEvidenceSchema.parse(raw);
		Id.parse(request.runId);
		const r = await readRun(this.db, p, request.runId);
		await this.authorize(p, r.workflow_id, 'read');
		await this.authorize(p, r.workflow_id, 'promote');
		if (
			r.workflow_id !== workflowId ||
			r.promotion_requested_by !== p.actorId ||
			!['promotion_requested', 'promotion_queued', 'promoted'].includes(r.status) ||
			r.promotion_evidence_digest !== request.evidenceDigest ||
			hash(shadowEvidence(r)) !== hash(request)
		)
			throw fail(
				'SHADOW_PROMOTION_DENIED',
				'Exact authorized evaluation evidence unavailable.',
				403,
			);
		const verified = await this.measure(p, r);
		if (!r.summary_json || hash(verified.summary) !== hash(r.summary_json))
			throw fail('SHADOW_RECEIPT_CHANGED', 'Measured evaluation evidence changed.');
		return ShadowMeasuredEvidenceSchema.parse({
			...request,
			sampleCount: verified.summary.sampleCount,
			externalWrites: verified.summary.externalWrites,
			passRateBps: verified.summary.passRateBps,
			passThresholdBps: r.pass_threshold_bps,
			promotionEligible: verified.summary.promotionEligible,
		});
	}
	/** Scoped worker sends the stable F05 request and independently polls its
	 * immutable applied receipt. A missing/uncertain response retains intent. */
	async dispatchPromotion(worker: Principal) {
		Ref.parse(worker.tenantId);
		Ref.parse(worker.actorId);
		const authority = this.authority.canonicalPromotion;
		if (!authority)
			throw fail(
				'SHADOW_CANONICAL_PROMOTION_UNAVAILABLE',
				'Canonical promotion authority unavailable.',
				503,
			);
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 120, PromotionTopic);
		if (!claim) return null;
		try {
			const { id } = z.object({ id: Id }).strict().parse(claim.payload),
				r = await readRun(this.db, worker, id);
			await this.authorize(worker, r.workflow_id, 'promote');
			if (!r.promotion_requested_by)
				throw fail('SHADOW_PROMOTION_CONFLICT', 'Promotion requester missing.');
			const requester = { tenantId: worker.tenantId, actorId: r.promotion_requested_by };
			await this.authorize(requester, r.workflow_id, 'promote');
			const request = promotionRequest(r);
			if (r.status === 'promotion_requested') {
				const queued = validateQueue(await authority.queue(requester, request), request);
				return (
					await this.coordinator.execute(
						{
							...worker,
							operation: 'f46.canonical.queue-result',
							idempotencyKey: hash([claim.id, claim.leaseId]),
							request: { id, receiptDigest: hash(queued) },
						},
						async (db) => {
							const started = Date.now(),
								current = await readRun(db, worker, id, true);
							if (
								current.status !== 'promotion_requested' ||
								current.promotion_operation_ref !== request.operationRef ||
								current.promotion_evidence_digest !== request.shadow.evidenceDigest
							)
								throw fail('SHADOW_PROMOTION_CONFLICT', 'Canonical promotion intent changed.');
							await db.query(
								`UPDATE ${runTable(db)} SET status='promotion_queued',version=version+1,canonical_promotion_id=$3,canonical_receipt_json=$4::jsonb WHERE tenant_id=$1 AND id=$2 AND status='promotion_requested'`,
								[worker.tenantId, id, queued.promotionId, canonicalNrj8nJson(queued)],
							);
							if (
								!(await new PostgresNrj8nOutbox(db).retry(
									worker.tenantId,
									claim.id,
									claim.leaseId,
									5,
								))
							)
								throw fail('SHADOW_PROMOTION_LEASE_LOST', 'Canonical promotion lease lost.');
							await new PostgresUsageLedgerRepository(db).append({
								tenantId: worker.tenantId,
								actorId: worker.actorId,
								featureId: 'R03-F46',
								entityId: id,
								action: 'canonical_promotion_queued',
								latencyMs: Math.max(0, Date.now() - started),
							});
							return { id, status: 'promotion_queued' as const, promotionId: queued.promotionId };
						},
					)
				).result;
			}
			if (r.status !== 'promotion_queued' || !r.canonical_promotion_id)
				throw fail('SHADOW_PROMOTION_CONFLICT', 'Canonical queued promotion not found.');
			const receipt = validateStatus(
				await authority.status(requester, request, r.canonical_promotion_id),
				request,
				r.canonical_promotion_id,
			);
			if (receipt.status !== 'applied') {
				if (!(await box.retry(worker.tenantId, claim.id, claim.leaseId, 5)))
					throw fail('SHADOW_PROMOTION_LEASE_LOST', 'Canonical promotion lease lost.');
				return { id, status: 'promotion_queued' as const, promotionId: receipt.promotionId };
			}
			const promotionDigest = hash(receipt);
			return (
				await this.coordinator.execute(
					{
						...worker,
						operation: 'f46.canonical.applied-result',
						idempotencyKey: hash([claim.id, claim.leaseId]),
						request: { id, promotionDigest },
					},
					async (db) => {
						const started = Date.now(),
							current = await readRun(db, worker, id, true);
						if (
							current.status !== 'promotion_queued' ||
							current.canonical_promotion_id !== receipt.promotionId ||
							current.promotion_evidence_digest !== request.shadow.evidenceDigest
						)
							throw fail('SHADOW_PROMOTION_CONFLICT', 'Canonical queue changed.');
						if (
							!(await new PostgresNrj8nOutbox(db).complete(
								worker.tenantId,
								claim.id,
								claim.leaseId,
							))
						)
							throw fail('SHADOW_PROMOTION_LEASE_LOST', 'Canonical promotion lease lost.');
						await db.query(
							`UPDATE ${runTable(db)} SET status='promoted',version=version+1,promotion_digest=$3,canonical_receipt_json=$4::jsonb WHERE tenant_id=$1 AND id=$2 AND status='promotion_queued'`,
							[worker.tenantId, id, promotionDigest, canonicalNrj8nJson(receipt)],
						);
						await new PostgresUsageLedgerRepository(db).append({
							tenantId: worker.tenantId,
							actorId: worker.actorId,
							featureId: 'R03-F46',
							entityId: id,
							action: 'canonical_promotion_applied',
							latencyMs: Math.max(0, Date.now() - started),
						});
						await new PostgresNrj8nOutbox(db).enqueue({
							tenantId: worker.tenantId,
							eventKey: 'f46:' + id + ':promoted',
							topic: SHADOW_EVAL_EVENT_TYPE,
							payload: {
								id,
								workflowId: r.workflow_id,
								status: 'promoted',
								evidenceDigest: request.shadow.evidenceDigest,
								promotionDigest,
							},
						});
						return {
							id,
							status: 'promoted' as const,
							promotionId: receipt.promotionId,
							promotionDigest,
						};
					},
				)
			).result;
		} catch (error) {
			await box.retry(worker.tenantId, claim.id, claim.leaseId, 5);
			throw error;
		}
	}
}
