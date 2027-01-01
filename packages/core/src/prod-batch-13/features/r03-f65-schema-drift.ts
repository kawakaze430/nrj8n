import { z } from 'zod';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { detectSchemaDrift, driftHash, verifyDriftRenames } from './r03-f65-contract';

export const SCHEMA_DRIFT_EVENT_TYPE =
	'com.kestrel.r03.automated_schema_drift_detector_self_healing_field_mapper.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Hex = z.string().regex(/^[a-f0-9]{64}$/);
export const CreateSchemaDriftSchema = z
	.object({ workflowId: Ref, triggerSource: Ref, observationId: Ref })
	.strict();
export const UpdateSchemaDriftSchema = z
	.object({ id: Hex, version: z.number().int().positive(), approvalId: Ref })
	.strict();
export type CreateSchemaDriftInput = z.infer<typeof CreateSchemaDriftSchema>;
export type UpdateSchemaDriftInput = z.infer<typeof UpdateSchemaDriftSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'observe' | 'review' | 'apply' | 'read';
export type SchemaDriftPayload = {
	workflowId: string;
	triggerSource: string;
	observationId: string;
};
export type DriftSource = {
	tenantId: string;
	workflowId: string;
	triggerSource: string;
	observationId: string;
	revision: string;
	payloadRef: string;
	payload: unknown;
	contract: unknown;
};
type ProposalContext = {
	tenantId: string;
	workflowId: string;
	triggerSource: string;
	revision: string;
	contractDigest: string;
	violations: Array<{ path: string; reason: string }>;
	observedFields: string[];
};
export type DriftApproval = {
	tenantId: string;
	workflowId: string;
	triggerSource: string;
	revision: string;
	id: string;
	reviewerId: string;
	patchDigest: string;
	approved: boolean;
	human: boolean;
};
export type DriftApplyReceipt = {
	tenantId: string;
	workflowId: string;
	triggerSource: string;
	operationId: string;
	patchDigest: string;
	priorRevision: string;
	newRevision: string;
	receiptId: string;
	applied: boolean;
};
type DriftPauseReceipt = {
	tenantId: string;
	workflowId: string;
	triggerSource: string;
	observationId: string;
	operationId: string;
	receiptId: string;
	paused: boolean;
};
export type SchemaDriftAuthority = {
	authorize(p: Principal, workflowId: string, action: Action): Promise<boolean>;
	/** Resolve the authenticated ingress observation and pinned revision from the
	 * execution store. Never trust client-supplied contract or payload fields. */
	readObservation(p: Principal, input: CreateSchemaDriftInput): Promise<DriftSource | null>;
	/** Receives schema metadata, not customer payload values. Must be a DLP-checked R38 adapter. */
	proposeRenames?(context: ProposalContext): Promise<unknown>;
	/** F03 HITL adapter: lookup a distinct authenticated human's decision. */
	readApproval(p: Principal, approvalId: string): Promise<DriftApproval | null>;
	/** Exact revision compare-and-swap, idempotent by operationId, and verified current
	 * authorization/approval. Implementations must NOT apply on a stale revision. */
	applyMapping(request: {
		tenantId: string;
		workflowId: string;
		triggerSource: string;
		operationId: string;
		revision: string;
		approvalId: string;
		patchDigest: string;
		mappings: Array<{ fromObserved: string; toExpected: string }>;
	}): Promise<DriftApplyReceipt | null>;
	/** F57 DLQ adapter: durably hold the original observation idempotently. */
	pauseObservation(request: {
		tenantId: string;
		workflowId: string;
		triggerSource: string;
		observationId: string;
		payloadRef: string;
		operationId: string;
	}): Promise<DriftPauseReceipt | null>;
};
type Row = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	workflow_id: string;
	trigger_source: string;
	observation_id: string;
	revision: string;
	observer_id: string;
	payload_ref: string;
	contract_digest: string;
	payload_digest: string;
	violations_json: Array<{ path: string; reason: string }>;
	mappings_json: Array<{ fromObserved: string; toExpected: string }>;
	patch_digest: string | null;
	status: 'healthy' | 'pause_pending' | 'paused_dlq' | 'approved' | 'healed';
	version: number;
	approval_id: string | null;
	reviewer_id: string | null;
	pause_receipt: string | null;
	apply_receipt: string | null;
	new_revision: string | null;
};
export class SchemaDriftError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SchemaDriftError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new SchemaDriftError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_schema_drift_mapper_f65');
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
const observationKey = (p: Principal, input: CreateSchemaDriftInput) =>
	driftHash([
		'f65-observation-v1',
		p.tenantId,
		input.workflowId,
		input.triggerSource,
		input.observationId,
	]);
const operation = (id: string, kind: string) => driftHash(['f65', id, kind]);
async function authorized(
	a: SchemaDriftAuthority,
	p: Principal,
	workflowId: string,
	action: Action,
) {
	scope(p);
	Ref.parse(workflowId);
	if (!(await a.authorize(p, workflowId, action)))
		throw fail('DRIFT_FORBIDDEN', 'Schema drift access denied.', 403);
}
async function readRow(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		(
			await db.query<Row>(
				`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
function dto(row: Row) {
	return {
		id: row.id,
		workflowId: row.workflow_id,
		triggerSource: row.trigger_source,
		observationId: row.observation_id,
		revision: row.revision,
		contractDigest: row.contract_digest,
		violations: row.violations_json,
		mappings: row.mappings_json,
		patchDigest: row.patch_digest,
		status: row.status,
		version: row.version,
		pauseReceipt: row.pause_receipt,
		approvalId: row.approval_id,
		applyReceipt: row.apply_receipt,
		newRevision: row.new_revision,
		allowDownstream: row.status === 'healthy',
	};
}
function verifiedSource(
	p: Principal,
	input: CreateSchemaDriftInput,
	s: DriftSource | null,
): s is DriftSource {
	return (
		!!s &&
		s.tenantId === p.tenantId &&
		s.workflowId === input.workflowId &&
		s.triggerSource === input.triggerSource &&
		s.observationId === input.observationId &&
		Ref.safeParse(s.revision).success &&
		Ref.safeParse(s.payloadRef).success
	);
}
async function candidate(
	a: SchemaDriftAuthority,
	p: Principal,
	s: DriftSource,
	contractDigest: string,
	violations: ReturnType<typeof detectSchemaDrift>,
) {
	if (!a.proposeRenames || !violations.length) return [];
	const observedFields =
		s.payload && typeof s.payload === 'object' && !Array.isArray(s.payload)
			? Object.keys(s.payload).sort()
			: [];
	try {
		const proposal = await a.proposeRenames({
			tenantId: p.tenantId,
			workflowId: s.workflowId,
			triggerSource: s.triggerSource,
			revision: s.revision,
			contractDigest,
			violations,
			observedFields,
		});
		return verifyDriftRenames(s.contract, s.payload, proposal);
	} catch {
		return [];
	}
}
function sameObservation(row: Row, s: DriftSource, contractDigest: string, payloadDigest: string) {
	if (
		row.revision !== s.revision ||
		row.payload_ref !== s.payloadRef ||
		row.contract_digest !== contractDigest ||
		row.payload_digest !== payloadDigest
	)
		throw fail('DRIFT_OBSERVATION_CONFLICT', 'The verified observation identity changed.');
}
function approvalMatches(row: Row, receipt: DriftApproval | null): receipt is DriftApproval {
	if (
		!receipt ||
		!Object.is(receipt.approved, true) ||
		!Object.is(receipt.human, true) ||
		receipt.reviewerId === row.observer_id
	)
		return false;
	return (
		receipt.tenantId === row.tenant_id &&
		receipt.workflowId === row.workflow_id &&
		receipt.triggerSource === row.trigger_source &&
		receipt.revision === row.revision &&
		receipt.patchDigest === row.patch_digest &&
		Ref.safeParse(receipt.reviewerId).success
	);
}
function pauseMatches(row: Row, receipt: DriftPauseReceipt | null): receipt is DriftPauseReceipt {
	return (
		!!receipt &&
		Object.is(receipt.paused, true) &&
		receipt.tenantId === row.tenant_id &&
		receipt.workflowId === row.workflow_id &&
		receipt.triggerSource === row.trigger_source &&
		receipt.observationId === row.observation_id &&
		receipt.operationId === operation(row.id, 'pause') &&
		Ref.safeParse(receipt.receiptId).success
	);
}
function applyMatches(row: Row, receipt: DriftApplyReceipt | null): receipt is DriftApplyReceipt {
	if (
		!receipt ||
		!Object.is(receipt.applied, true) ||
		receipt.priorRevision !== row.revision ||
		receipt.newRevision === row.revision
	)
		return false;
	return (
		receipt.tenantId === row.tenant_id &&
		receipt.workflowId === row.workflow_id &&
		receipt.triggerSource === row.trigger_source &&
		receipt.operationId === operation(row.id, 'apply') &&
		receipt.patchDigest === row.patch_digest &&
		Ref.safeParse(receipt.receiptId).success &&
		Ref.safeParse(receipt.newRevision).success
	);
}
/** Fail-closed pre-sink admission. A breaking observation is never returned as
 * allowed, even if DLQ or R38 is offline. The database transaction records one
 * immutable observation and durable pause intent. External work is retried
 * with stable operation identities; only verified receipts change status. */
export class SchemaDriftService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: SchemaDriftAuthority,
	) {}
	async create(p: Principal, raw: CreateSchemaDriftInput) {
		const input = CreateSchemaDriftSchema.parse(raw);
		await authorized(this.authority, p, input.workflowId, 'observe');
		const s = await this.authority.readObservation(p, input);
		if (!verifiedSource(p, input, s))
			throw fail(
				'DRIFT_SOURCE_UNVERIFIED',
				'Observation unavailable or outside authorized scope.',
				403,
			);
		const violations = detectSchemaDrift(s.contract, s.payload),
			contractDigest = driftHash(s.contract),
			payloadDigest = driftHash(s.payload),
			id = observationKey(p, input);
		const prior = await readRow(this.db, p, id);
		if (prior) {
			sameObservation(prior, s, contractDigest, payloadDigest);
			return dto(prior);
		}
		const mappings = await candidate(this.authority, p, s, contractDigest, violations);
		const patchDigest = mappings.length
			? driftHash({ id, revision: s.revision, contractDigest, mappings })
			: null;
		const status = violations.length ? 'pause_pending' : 'healthy';
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f65.observe',
				idempotencyKey: id,
				request: { ...input, revision: s.revision, contractDigest, payloadDigest },
			},
			async (db) => {
				const inserted = await db.query(
					`INSERT INTO ${table(db)} (id,tenant_id,workflow_id,trigger_source,observation_id,revision,observer_id,payload_ref,contract_digest,payload_digest,violations_json,mappings_json,patch_digest,status)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14) ON CONFLICT (id) DO NOTHING RETURNING id`,
					[
						id,
						p.tenantId,
						input.workflowId,
						input.triggerSource,
						input.observationId,
						s.revision,
						p.actorId,
						s.payloadRef,
						contractDigest,
						payloadDigest,
						JSON.stringify(violations),
						JSON.stringify(mappings),
						patchDigest,
						status,
					],
				);
				const row = await readRow(db, p, id, true);
				if (!row) throw new Error('Observation missing.');
				sameObservation(row, s, contractDigest, payloadDigest);
				if (inserted.rowCount === 1 && violations.length)
					await new PostgresNrj8nOutbox(db).enqueue({
						tenantId: p.tenantId,
						eventKey: operation(id, 'pause'),
						topic: 'nrj8n.drift.pause',
						payload: { id, workflowId: input.workflowId, observationId: input.observationId },
					});
				return { id };
			},
		);
		const saved = await readRow(this.db, p, id);
		if (!saved) throw new Error('Observation missing.');
		return dto(saved);
	}
	async getById(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const row = await readRow(this.db, p, id);
		if (!row) return null;
		await authorized(this.authority, p, row.workflow_id, 'read');
		return dto(row);
	}
	/** Worker can retry the same pause even after a crash before receipt persistence. */
	async pause(p: Principal, id: string) {
		const row = await this.required(p, id, 'apply');
		if (row.status !== 'pause_pending') return dto(row);
		const receipt = await this.authority.pauseObservation({
			tenantId: p.tenantId,
			workflowId: row.workflow_id,
			triggerSource: row.trigger_source,
			observationId: row.observation_id,
			payloadRef: row.payload_ref,
			operationId: operation(id, 'pause'),
		});
		if (!pauseMatches(row, receipt))
			throw fail(
				'DRIFT_DLQ_UNCONFIRMED',
				'DLQ pause not confirmed; downstream remains blocked.',
				503,
			);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f65.pause',
				idempotencyKey: id,
				request: { id, receiptId: receipt.receiptId },
			},
			async (db) => {
				const result = await db.query(
					`UPDATE ${table(db)} SET status='paused_dlq',pause_receipt=$3,version=version+1 WHERE tenant_id=$1 AND id=$2 AND status='pause_pending' RETURNING id`,
					[p.tenantId, id, receipt.receiptId],
				);
				if (result.rowCount !== 1) {
					const current = await readRow(db, p, id, true);
					if (current?.pause_receipt !== receipt.receiptId)
						throw fail('DRIFT_PAUSE_CONFLICT', 'Conflicting pause evidence.');
				}
				return { id };
			},
		);
		return dto(await this.required(p, id, 'apply'));
	}
	/** Only the trusted F03 approval lookup can authorize a verified rename patch.
	 * A writer cannot self-approve by supplying a boolean or a disclosed token. */
	async update(p: Principal, raw: UpdateSchemaDriftInput) {
		const input = UpdateSchemaDriftSchema.parse(raw),
			row = await this.required(p, input.id, 'review');
		if (!row.patch_digest || !row.mappings_json.length)
			throw fail('DRIFT_NO_VERIFIED_PATCH', 'No verified mapping exists.');
		const receipt = await this.authority.readApproval(p, input.approvalId);
		if (
			!approvalMatches(row, receipt) ||
			receipt.id !== input.approvalId ||
			receipt.reviewerId !== p.actorId
		)
			throw fail('DRIFT_APPROVAL_REQUIRED', 'Independent human approval is required.', 403);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f65.approve',
				idempotencyKey: input.approvalId,
				request: { ...input, patchDigest: row.patch_digest },
			},
			async (db) => {
				const result = await db.query(
					`UPDATE ${table(db)} SET status='approved',approval_id=$4,reviewer_id=$5,version=version+1
				WHERE tenant_id=$1 AND id=$2 AND version=$3 AND status='paused_dlq' RETURNING id`,
					[p.tenantId, input.id, input.version, input.approvalId, p.actorId],
				);
				if (result.rowCount !== 1)
					throw fail('DRIFT_VERSION_CONFLICT', 'Observation version or status changed.');
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: operation(input.id, 'apply'),
					topic: 'nrj8n.drift.apply',
					payload: { id: input.id, workflowId: row.workflow_id, patchDigest: row.patch_digest },
				});
				return { id: input.id };
			},
		);
		return dto(await this.required(p, input.id, 'review'));
	}
	async apply(p: Principal, id: string) {
		const row = await this.required(p, id, 'apply');
		if (row.status === 'healed') return dto(row);
		if (row.status !== 'approved' || !row.approval_id || !row.patch_digest)
			throw fail('DRIFT_APPROVAL_REQUIRED', 'Mapping not approved.');
		const approval = await this.authority.readApproval(p, row.approval_id);
		if (
			!approvalMatches(row, approval) ||
			approval.id !== row.approval_id ||
			approval.reviewerId !== row.reviewer_id
		)
			throw fail('DRIFT_APPROVAL_REVOKED', 'Approval is no longer valid.', 403);
		const receipt = await this.authority.applyMapping({
			tenantId: p.tenantId,
			workflowId: row.workflow_id,
			triggerSource: row.trigger_source,
			operationId: operation(id, 'apply'),
			revision: row.revision,
			approvalId: row.approval_id,
			patchDigest: row.patch_digest,
			mappings: row.mappings_json,
		});
		if (!applyMatches(row, receipt))
			throw fail('DRIFT_APPLY_UNCONFIRMED', 'Mapping revision change not confirmed.', 503);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f65.apply',
				idempotencyKey: id,
				request: { id, receiptId: receipt.receiptId, newRevision: receipt.newRevision },
			},
			async (db) => {
				const result = await db.query(
					`UPDATE ${table(db)} SET status='healed',apply_receipt=$3,new_revision=$4,version=version+1
				WHERE tenant_id=$1 AND id=$2 AND status='approved' RETURNING id`,
					[p.tenantId, id, receipt.receiptId, receipt.newRevision],
				);
				if (result.rowCount !== 1) {
					const current = await readRow(db, p, id, true);
					if (
						!current ||
						current.apply_receipt !== receipt.receiptId ||
						current.new_revision !== receipt.newRevision
					)
						throw fail('DRIFT_APPLY_CONFLICT', 'Conflicting apply evidence.');
				}
				return { id };
			},
		);
		return dto(await this.required(p, id, 'apply'));
	}
	/** Topic-scoped worker; never claims unrelated F03/F57 events. */
	async dispatch(p: Principal, kind: 'pause' | 'apply') {
		scope(p);
		const outbox = new PostgresNrj8nOutbox(this.db),
			topic = 'nrj8n.drift.' + kind;
		const [event] = await outbox.claim(p.tenantId, 1, 30, topic);
		if (!event) return null;
		try {
			const payload = z.object({ id: Hex }).passthrough().parse(event.payload);
			const result =
				kind === 'pause' ? await this.pause(p, payload.id) : await this.apply(p, payload.id);
			if (!(await outbox.complete(p.tenantId, event.id, event.leaseId)))
				throw fail('DRIFT_LEASE_LOST', 'Worker lease expired.');
			return result;
		} catch (error) {
			await outbox.retry(p.tenantId, event.id, event.leaseId, 5);
			throw error;
		}
	}
	private async required(p: Principal, id: string, action: Action) {
		Hex.parse(id);
		scope(p);
		const row = await readRow(this.db, p, id);
		if (!row) throw fail('DRIFT_NOT_FOUND', 'Observation not found.', 404);
		await authorized(this.authority, p, row.workflow_id, action);
		return row;
	}
}
