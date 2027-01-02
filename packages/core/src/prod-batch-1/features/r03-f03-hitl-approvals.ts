import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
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
	sha256Canonical,
} from '../shared/resilience-and-crypto';

export const HITL_APPROVAL_FEATURE_ID = 'R03-F03' as const;
export const HITL_APPROVAL_EVENT_TYPE =
	'com.kestrel.r03.human_in_the_loop_approval_nodes.v1' as const;
const HITL_APPROVAL_EVENT_SOURCE = '/kestrel/core/r03-f03-hitl-approvals';

export const CreateHitlApprovalSchema = z
	.object({
		workflowId: z.string().trim().min(1).max(255),
		nodeId: z.string().trim().min(1).max(255),
		title: z.string().trim().min(1).max(512),
		requiredQuorum: z.number().int().min(1).max(20).default(1),
		approvers: z.array(z.string().trim().min(1).max(255)).min(1).max(100),
		expiresInSeconds: z.number().int().min(60).max(2592000).default(3600),
		metadata: z.record(z.string(), z.unknown()).optional(),
	})
	.strict();

export const UpdateHitlApprovalSchema = z
	.object({
		version: z.number().int().min(1),
		decision: z.enum(['approve', 'reject', 'escalate']),
		comment: z.string().max(4096).optional(),
		lamportClock: z.number().int().min(0).max(1_000_000_000),
	})
	.strict();

export type CreateHitlApprovalInput = z.infer<typeof CreateHitlApprovalSchema>;
export type UpdateHitlApprovalInput = z.infer<typeof UpdateHitlApprovalSchema>;
export type HitlDecisionAction = 'approve' | 'reject' | 'escalate';
export type HitlApprovalStatus = 'pending' | 'approved' | 'rejected' | 'escalated';

export interface HitlApprovalDecision {
	readonly actorId: string;
	readonly decision: HitlDecisionAction;
	readonly comment?: string;
	readonly lamportClock: number;
	readonly decidedAt: string;
}

export interface HitlApprovalPayload {
	readonly workflowId: string;
	readonly nodeId: string;
	readonly title: string;
	readonly createdBy: string;
	readonly requestDigest: string;
	readonly requiredQuorum: number;
	readonly approvers: readonly string[];
	readonly decisions: readonly HitlApprovalDecision[];
	readonly lamportClock: number;
	readonly quorumMet: boolean;
	readonly rejected: boolean;
	readonly expiresAt: string;
	readonly metadata?: Record<string, unknown>;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export interface HitlPrincipal {
	readonly tenantId: string;
	readonly actorId: string;
}

export interface HitlApprovalServiceOptions {
	readonly repo: PostgresFeatureStateRepository<HitlApprovalPayload>;
	readonly ledger: PostgresUsageLedgerRepository;
}

export interface CreateHitlApprovalResult {
	readonly record: FeatureStateRow<HitlApprovalPayload>;
	readonly deduplicated: boolean;
	readonly degradedFallbackUsed: boolean;
}

export class HitlApprovalError extends Error {
	readonly code: string;
	readonly statusCode: number;

	constructor(code: string, message: string, statusCode: number) {
		super(message);
		this.name = 'HitlApprovalError';
		this.code = code;
		this.statusCode = statusCode;
	}
}

function validatePrincipal(principal: HitlPrincipal) {
	if (
		![principal.tenantId, principal.actorId].every(
			(value) =>
				typeof value === 'string' &&
				value.trim().length > 0 &&
				Buffer.byteLength(value, 'utf8') <= 255 &&
				!value.includes('\0'),
		)
	) {
		throw new HitlApprovalError('INVALID_PRINCIPAL', 'Invalid authenticated scope.', 400);
	}
}

function normalizeCreate(raw: CreateHitlApprovalInput) {
	const input = CreateHitlApprovalSchema.parse(raw);
	const approvers = [...new Set(input.approvers)].sort();
	if (input.requiredQuorum > approvers.length) {
		throw new HitlApprovalError('INVALID_QUORUM', 'Quorum exceeds distinct approvers.', 400);
	}
	const { metadata, ...fields } = input;
	const normalized = { ...fields, approvers, ...(metadata === undefined ? {} : { metadata }) };
	let json: string;
	try {
		json = canonicalNrj8nJson(normalized);
	} catch {
		throw new HitlApprovalError('INVALID_METADATA', 'Approval metadata must be finite JSON.', 400);
	}
	if (Buffer.byteLength(json, 'utf8') > 64 * 1024) {
		throw new HitlApprovalError('INVALID_METADATA', 'Approval request exceeds 64 KiB.', 400);
	}
	return { input: normalized, json };
}

/** Only the authenticated, assigned actor contributes a single irrevocable vote.
 * Row-locked storage serializes concurrent deltas; stale nonfuture snapshots can
 * contribute a new distinct vote, but terminal approvals cannot be rewritten. */
export function applyHitlDecision(
	existing: FeatureStateRow<HitlApprovalPayload>,
	principal: HitlPrincipal,
	raw: UpdateHitlApprovalInput,
	nowMs = Date.now(),
) {
	validatePrincipal(principal);
	const parsed = UpdateHitlApprovalSchema.parse(raw);
	if (
		existing.tenantId !== principal.tenantId ||
		!existing.payload.approvers.includes(principal.actorId)
	) {
		throw new HitlApprovalError('HITL_APPROVAL_NOT_FOUND', 'Approval not found.', 404);
	}
	if (
		!Number.isFinite(nowMs) ||
		!Number.isFinite(Date.parse(existing.payload.expiresAt)) ||
		nowMs >= Date.parse(existing.payload.expiresAt)
	) {
		throw new HitlApprovalError('HITL_APPROVAL_EXPIRED', 'Approval has expired.', 409);
	}
	if (!['pending', 'escalated'].includes(existing.status)) {
		throw new HitlApprovalError('HITL_APPROVAL_TERMINAL', 'Approval is already terminal.', 409);
	}
	if (parsed.version > existing.version) {
		throw new HitlApprovalError('VERSION_CONFLICT', 'Approval snapshot is from the future.', 409);
	}
	if (existing.payload.decisions.some((entry) => entry.actorId === principal.actorId)) {
		throw new HitlApprovalError('DUPLICATE_APPROVER_DECISION', 'Actor already voted.', 409);
	}
	const nextClock = Math.max(existing.payload.lamportClock, parsed.lamportClock) + 1;
	const decision: HitlApprovalDecision = {
		actorId: principal.actorId,
		decision: parsed.decision,
		...(parsed.comment === undefined ? {} : { comment: parsed.comment }),
		lamportClock: nextClock,
		decidedAt: new Date(nowMs).toISOString(),
	};
	const decisions = [...existing.payload.decisions, decision];
	const rejected = decisions.some((entry) => entry.decision === 'reject');
	const quorumMet =
		!rejected &&
		decisions.filter((entry) => entry.decision === 'approve').length >=
			existing.payload.requiredQuorum;
	const status: HitlApprovalStatus = rejected
		? 'rejected'
		: quorumMet
			? 'approved'
			: decisions.some((entry) => entry.decision === 'escalate')
				? 'escalated'
				: 'pending';
	const payload: HitlApprovalPayload = {
		...existing.payload,
		decisions,
		lamportClock: nextClock,
		quorumMet,
		rejected,
	};
	return { status, payload };
}

export class HitlApprovalService {
	private readonly repo: PostgresFeatureStateRepository<HitlApprovalPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;

	constructor(options: HitlApprovalServiceOptions) {
		this.repo = options.repo;
		this.ledger = options.ledger;
	}

	/** This service performs DB-only operations; production callers use the transaction
	 * wrappers below. No notification is sent before durable state commits. */
	async create(
		principal: HitlPrincipal,
		idempotencyKey: string,
		raw: CreateHitlApprovalInput,
	): Promise<CreateHitlApprovalResult> {
		validatePrincipal(principal);
		if (
			!idempotencyKey.trim() ||
			Buffer.byteLength(idempotencyKey, 'utf8') > 255 ||
			idempotencyKey.includes('\0')
		) {
			throw new HitlApprovalError('INVALID_IDEMPOTENCY_KEY', 'Invalid idempotency key.', 400);
		}
		const startedAt = performance.now();
		const { input, json } = normalizeCreate(raw);
		const requestDigest = createHash('sha256')
			.update(canonicalNrj8nJson({ actorId: principal.actorId, json }))
			.digest('hex');
		const replay = (record: FeatureStateRow<HitlApprovalPayload>): CreateHitlApprovalResult => {
			assertHitlApprovalEvidence(record);
			if (
				record.payload.requestDigest !== requestDigest ||
				record.payload.createdBy !== principal.actorId
			) {
				throw new HitlApprovalError(
					'IDEMPOTENCY_PAYLOAD_CONFLICT',
					'Approval key already belongs to another request.',
					409,
				);
			}
			return {
				record,
				deduplicated: true,
				degradedFallbackUsed: record.payload.degradedFallbackUsed,
			};
		};
		const prior = await this.repo.findByIdempotencyKey(principal.tenantId, idempotencyKey);
		if (prior) return replay(prior);
		const now = Date.now();
		const expiresAt = new Date(now + input.expiresInSeconds * 1000).toISOString();
		const cloudEvent = buildCloudEventEnvelope<Record<string, unknown>>({
			type: HITL_APPROVAL_EVENT_TYPE,
			source: HITL_APPROVAL_EVENT_SOURCE,
			subject: `${input.workflowId}:${input.nodeId}`,
			tenantId: principal.tenantId,
			nowIso: new Date(now).toISOString(),
			data: {
				workflowId: input.workflowId,
				nodeId: input.nodeId,
				requiredQuorum: input.requiredQuorum,
				expiresAt,
			},
		});
		const payload: HitlApprovalPayload = {
			workflowId: input.workflowId,
			nodeId: input.nodeId,
			title: input.title,
			createdBy: principal.actorId,
			requestDigest,
			requiredQuorum: input.requiredQuorum,
			approvers: input.approvers,
			decisions: [],
			lamportClock: 0,
			quorumMet: false,
			rejected: false,
			expiresAt,
			...(input.metadata === undefined ? {} : { metadata: input.metadata }),
			cloudEvent,
			degradedFallbackUsed: true,
		};
		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: 'pending',
			payload,
			auditChecksum: sha256Canonical({
				tenantId: principal.tenantId,
				idempotencyKey,
				status: 'pending',
				payload,
			}),
		});
		if (deduplicated) return replay(record);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: HITL_APPROVAL_FEATURE_ID,
			entityId: record.id,
			action: 'hitl_approval.create',
			latencyMs: Math.max(0, Math.round(performance.now() - startedAt)),
		});
		return { record, deduplicated: false, degradedFallbackUsed: true };
	}

	async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}

	async decide(principal: HitlPrincipal, id: string, input: UpdateHitlApprovalInput) {
		const startedAt = performance.now();
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing)
			throw new HitlApprovalError('HITL_APPROVAL_NOT_FOUND', 'Approval not found.', 404);
		assertHitlApprovalEvidence(existing);
		const { status, payload } = applyHitlDecision(existing, principal, input);
		const record = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: existing.version,
			status,
			payload,
			auditChecksum: sha256Canonical({
				tenantId: principal.tenantId,
				id,
				version: existing.version + 1,
				status,
				payload,
			}),
		});
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: HITL_APPROVAL_FEATURE_ID,
			entityId: id,
			action: `hitl_approval.decide.${input.decision}`,
			latencyMs: Math.max(0, Math.round(performance.now() - startedAt)),
		});
		return record;
	}

	async remove(principal: HitlPrincipal, id: string): Promise<boolean> {
		const row = await this.repo.findById(principal.tenantId, id);
		if (!row) return false;
		throw new HitlApprovalError(
			'HITL_APPROVAL_IMMUTABLE',
			'Approval decisions and history cannot be deleted.',
			409,
		);
	}
}

export type HitlWorkflowAuthorizer = (
	db: SqlQueryExecutor,
	principal: HitlPrincipal,
	workflowId: string,
	approvers: readonly string[],
) => Promise<boolean>;

export async function createHitlApprovalTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: HitlPrincipal,
	key: string,
	raw: CreateHitlApprovalInput,
	authorize: HitlWorkflowAuthorizer,
) {
	const { input, json } = normalizeCreate(raw);
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.hitl.create',
			idempotencyKey: key,
			request: { normalized: json },
		},
		async (db) => {
			if (!(await authorize(db, principal, input.workflowId, input.approvers))) {
				throw new HitlApprovalError(
					'WORKFLOW_TARGET_FORBIDDEN',
					'Workflow or approver access denied.',
					403,
				);
			}
			const service = new HitlApprovalService({
				repo: new PostgresFeatureStateRepository<HitlApprovalPayload>(
					db,
					'nrj8n_core_f03_state_f03',
				),
				ledger: new PostgresUsageLedgerRepository(db),
			});
			const created = await service.create(principal, key, input);
			if (!created.deduplicated) {
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: principal.tenantId,
					eventKey: `hitl:${created.record.id}:created`,
					topic: 'nrj8n.hitl.approval.created',
					payload: { approvalId: created.record.id, eventId: created.record.payload.cloudEvent.id },
				});
			}
			return {
				approvalId: created.record.id,
				status: created.record.status,
				version: created.record.version,
			};
		},
	);
}

export async function decideHitlApprovalTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: HitlPrincipal,
	id: string,
	key: string,
	raw: UpdateHitlApprovalInput,
	authorize: HitlWorkflowAuthorizer,
) {
	const input = UpdateHitlApprovalSchema.parse(raw);
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.hitl.decide',
			idempotencyKey: key,
			request: {
				id,
				decision: input.decision,
				version: input.version,
				lamportClock: input.lamportClock,
				...(input.comment === undefined ? {} : { comment: input.comment }),
			},
		},
		async (db) => {
			const table = qualifyNrj8nTable(db, 'nrj8n_core_f03_state_f03');
			const locked = await db.query(
				`SELECT id FROM ${table} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
				[principal.tenantId, id],
			);
			if (locked.rowCount !== 1)
				throw new HitlApprovalError('HITL_APPROVAL_NOT_FOUND', 'Approval not found.', 404);
			const repo = new PostgresFeatureStateRepository<HitlApprovalPayload>(
				db,
				'nrj8n_core_f03_state_f03',
			);
			const existing = await repo.findById(principal.tenantId, id);
			if (
				!existing ||
				!(await authorize(db, principal, existing.payload.workflowId, [principal.actorId]))
			) {
				throw new HitlApprovalError('HITL_APPROVAL_NOT_FOUND', 'Approval not found.', 404);
			}
			const service = new HitlApprovalService({
				repo,
				ledger: new PostgresUsageLedgerRepository(db),
			});
			const record = await service.decide(principal, id, input);
			await new PostgresNrj8nOutbox(db).enqueue({
				tenantId: principal.tenantId,
				eventKey: `hitl:${record.id}:v${record.version}`,
				topic: 'nrj8n.hitl.approval.decision',
				payload: { approvalId: record.id, status: record.status, version: record.version },
			});
			return {
				approvalId: record.id,
				status: record.status,
				version: record.version,
				checksum: record.auditChecksum,
			};
		},
	);
}

function validHitlVoteOrder(row: FeatureStateRow<HitlApprovalPayload>) {
	const p = row.payload;
	const created = Date.parse(p.cloudEvent.time), expiry = Date.parse(p.expiresAt);
	if (!Number.isFinite(created) || !Number.isFinite(expiry) || expiry <= created ||
		p.cloudEvent.tenantid !== row.tenantId || new Set(p.approvers).size !== p.approvers.length ||
		!Number.isInteger(p.requiredQuorum) || p.requiredQuorum < 1 || p.requiredQuorum > p.approvers.length)
		return false;
	let clock = 0, previous = created;
	for (const vote of p.decisions) {
		const at = Date.parse(vote.decidedAt);
		if (!['approve', 'reject', 'escalate'].includes(vote.decision) ||
			!Number.isSafeInteger(vote.lamportClock) || vote.lamportClock <= clock ||
			!Number.isFinite(at) || at < previous || at >= expiry) return false;
		clock = vote.lamportClock;
		previous = at;
	}
	return p.lamportClock === clock;
}

/** Validate persisted canonical approval evidence before any read or state change. */
export function assertHitlApprovalEvidence(row: FeatureStateRow<HitlApprovalPayload>) {
	const p = row.payload,
		checksum =
			row.version === 1
				? sha256Canonical({
						tenantId: row.tenantId,
						idempotencyKey: row.idempotencyKey,
						status: row.status,
						payload: p,
					})
				: sha256Canonical({
						tenantId: row.tenantId,
						id: row.id,
						version: row.version,
						status: row.status,
						payload: p,
					});
	const rejects = p.decisions.some((v) => v.decision === 'reject'),
		quorum =
			!rejects && p.decisions.filter((v) => v.decision === 'approve').length >= p.requiredQuorum;
	const status = rejects
		? 'rejected'
		: quorum
			? 'approved'
			: p.decisions.some((v) => v.decision === 'escalate')
				? 'escalated'
				: 'pending';
	if (
		checksum !== row.auditChecksum ||
		!validHitlVoteOrder(row) ||
		row.status !== status ||
		p.quorumMet !== quorum ||
		p.rejected !== rejects ||
		row.version !== p.decisions.length + 1 ||
		new Set(p.decisions.map((v) => v.actorId)).size !== p.decisions.length ||
		p.decisions.some((v) => !p.approvers.includes(v.actorId))
	)
		throw new HitlApprovalError(
			'HITL_EVIDENCE_CHANGED',
			'Canonical approval evidence invalid.',
			409,
		);
}

/** F54 must reuse the actual F03 row/decision transaction, never maintain a
 * second approval ledger or perform a remote vote while holding a card lock. */
export async function readF03CardSnapshot(
	db: SqlQueryExecutor,
	tenantId: string,
	approvalId: string,
	recipientActorId: string,
) {
	const repo = new PostgresFeatureStateRepository<HitlApprovalPayload>(
			db,
			'nrj8n_core_f03_state_f03',
		),
		row = await repo.findById(tenantId, approvalId);
	if (!row) return null;
	assertHitlApprovalEvidence(row);
	const p = row.payload;
	return {
		approvalId: row.id,
		tenantId: row.tenantId,
		workflowId: p.workflowId,
		nodeId: p.nodeId,
		creatorId: p.createdBy,
		version: row.version,
		status: row.status,
		expiresAtMs: Date.parse(p.expiresAt),
		auditChecksum: row.auditChecksum,
		recipientAssigned: p.approvers.includes(recipientActorId),
		recipientHasVoted: p.decisions.some((v) => v.actorId === recipientActorId),
	};
}
export async function commitF03CardDecisionInTransaction(
	db: SqlQueryExecutor,
	principal: HitlPrincipal,
	binding: {
		approvalId: string;
		approvalVersion: number;
		recipientActorId: string;
		previewDigest: string;
	},
	action: 'approve' | 'reject' | 'edit',
	editSummary: string | null,
	authorize: HitlWorkflowAuthorizer,
) {
	validatePrincipal(principal);
	if (
		!['approve', 'reject', 'edit'].includes(action) ||
		binding.recipientActorId !== principal.actorId ||
		!/^[a-f0-9]{64}$/.test(binding.previewDigest) ||
		(action === 'edit'
			? typeof editSummary !== 'string' ||
				editSummary.trim().length < 4 ||
				editSummary.length > 1000
			: editSummary !== null)
	)
		throw new HitlApprovalError('HITL_CARD_INVALID', 'Card action scope invalid.', 403);
	const table = qualifyNrj8nTable(db, 'nrj8n_core_f03_state_f03');
	const locked = await db.query(`SELECT id FROM ${table} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, [
		principal.tenantId,
		binding.approvalId,
	]);
	if (locked.rowCount !== 1)
		throw new HitlApprovalError('HITL_APPROVAL_NOT_FOUND', 'Approval not found.', 404);
	const snapshot = await readF03CardSnapshot(
		db,
		principal.tenantId,
		binding.approvalId,
		principal.actorId,
	);
	if (
		!snapshot ||
		!snapshot.recipientAssigned ||
		snapshot.recipientHasVoted ||
		!(await authorize(db, principal, snapshot.workflowId, [principal.actorId]))
	)
		throw new HitlApprovalError('HITL_APPROVAL_NOT_FOUND', 'Approval not found.', 404);
	if (snapshot.version !== binding.approvalVersion)
		throw new HitlApprovalError(
			'VERSION_CONFLICT',
			'Card must be refreshed against current approval version.',
			409,
		);
	const repo = new PostgresFeatureStateRepository<HitlApprovalPayload>(
			db,
			'nrj8n_core_f03_state_f03',
		),
		existing = await repo.findById(principal.tenantId, binding.approvalId);
	if (!existing) throw new HitlApprovalError('HITL_APPROVAL_NOT_FOUND', 'Approval not found.', 404);
	// An edit rejects the original immutable approval and asks for a new draft;
	// it cannot release the original effect or silently change its preview.
	const service = new HitlApprovalService({ repo, ledger: new PostgresUsageLedgerRepository(db) });
	const record = await service.decide(principal, binding.approvalId, {
		version: binding.approvalVersion,
		decision: action === 'approve' ? 'approve' : 'reject',
		lamportClock: existing.payload.lamportClock,
		...(action === 'edit' ? { comment: 'Edit requested: ' + editSummary } : {}),
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: principal.tenantId,
		eventKey: 'hitl:' + record.id + ':v' + record.version,
		topic: 'nrj8n.hitl.approval.decision',
		payload: { approvalId: record.id, status: record.status, version: record.version },
	});
	if (action === 'edit')
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: principal.tenantId,
			eventKey: 'hitl:' + record.id + ':edit:' + record.version,
			topic: 'nrj8n.hitl.approval.edit-requested',
			payload: {
				approvalId: record.id,
				version: record.version,
				editDigest: sha256Canonical(editSummary),
				previewDigest: binding.previewDigest,
			},
		});
	const outcome =
		action === 'edit'
			? 'edit_requested'
			: record.status === 'escalated'
				? 'pending'
				: (record.status as 'pending' | 'approved' | 'rejected');
	return {
		approvalId: record.id,
		approvalVersion: record.version,
		outcome,
		decisionDigest: sha256Canonical({
			approvalId: record.id,
			version: record.version,
			checksum: record.auditChecksum,
			action,
			previewDigest: binding.previewDigest,
			editDigest: editSummary === null ? null : sha256Canonical(editSummary),
		}),
	};
}
