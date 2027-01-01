import { createHmac } from 'node:crypto';
import { z } from 'zod';
import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	type FeatureStateRow,
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch16FeatureRepository } from '../db/batch16-postgres-repository';
import {
	AUTONOMOUS_TOOLS,
	type AutonomousTool,
	type AutonomousApproval,
	type AutonomousSealedData,
	type ValidatedPlan,
	type ToolClassification,
	validateAutonomousPlan,
	derivePlanEffects,
	checkReservation,
	validateAutonomousApproval,
	sealAutonomousData,
	openAutonomousData,
} from './r03-f80-plan-gates';

export const AUTONOMOUS_NL_EXEC_EVENT_TYPE =
	'com.kestrel.r03.autonomous_natural_language_ai_execution.v1';
const TOPIC = 'nrj8n.autonomous.phase';
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Ref = z
	.string()
	.min(1)
	.max(128)
	.regex(/^[A-Za-z0-9_.:-]+$/);
const Phase = z.enum(['plan', 'shadow', 'promote', 'rollback']);
type PhaseType = z.infer<typeof Phase>;
type Status =
	| 'planning_queued'
	| 'planned'
	| 'shadow_queued'
	| 'awaiting_hitl'
	| 'shadow_verified'
	| 'promotion_queued'
	| 'promoted'
	| 'rollback_queued'
	| 'rolled_back'
	| 'budget_review';
export interface AutonomousPrincipal {
	tenantId: string;
	actorId: string;
}
export class AutonomousNlExecError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'AutonomousNlExecError';
	}
}

export const CreateAutonomousNlExecSchema = z
	.object({
		naturalLanguageBrief: z.string().trim().min(10).max(4000),
		mcpToolSurface: z.array(z.enum(AUTONOMOUS_TOOLS)).min(1).max(AUTONOMOUS_TOOLS.length),
		maxBudgetCents: z.number().int().min(1).max(50_000),
		maxLoopSteps: z.number().int().min(1).max(50),
		planningBudgetCents: z.number().int().min(1).max(50_000),
		planningSteps: z.number().int().min(1).max(50),
	})
	.strict();
export const UpdateAutonomousNlExecSchema = z
	.object({
		version: z.number().int().positive(),
		action: z.enum(['shadow', 'promote', 'rollback']),
		reserveBudgetCents: z.number().int().min(1).max(50_000),
		reserveSteps: z.number().int().min(1).max(50),
		approvalId: Ref.optional(),
	})
	.strict();
export type CreateAutonomousNlExecInput = z.infer<typeof CreateAutonomousNlExecSchema>;
export type UpdateAutonomousNlExecInput = z.infer<typeof UpdateAutonomousNlExecSchema>;

export interface AutonomousNlExecPayload {
	createdBy: string;
	requestDigest: string;
	encryptedBrief: AutonomousSealedData;
	encryptedPlan?: AutonomousSealedData;
	mcpToolSurface: readonly AutonomousTool[];
	planDigest?: string;
	requiresApproval: boolean;
	hasPayment: boolean;
	maxBudgetCents: number;
	maxLoopSteps: number;
	spentCents: number;
	stepsUsed: number;
	reservedCents: number;
	reservedSteps: number;
	phase: PhaseType | null;
	approvalId?: string;
	approvalEvidenceDigest?: string;
	shadowEvidenceDigest?: string;
	deploymentReceiptDigest?: string;
	executionStatus: Status;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type AutonomousAuthorizer = (
	principal: AutonomousPrincipal,
	action: 'create' | 'shadow' | 'promote' | 'rollback' | 'run',
	tools: readonly AutonomousTool[],
) => Promise<boolean>;
/** Actual F12/F03/F54 registry and authenticated approval adapter. A caller
 * cannot assert its own effects, approvals, provider costs or success. */
export interface AutonomousPolicy {
	prepareBrief(principal: AutonomousPrincipal, brief: string): Promise<string | null>;
	classify(
		principal: AutonomousPrincipal,
		plan: ValidatedPlan,
	): Promise<readonly ToolClassification[]>;
	resolveApproval(
		principal: AutonomousPrincipal,
		approvalId: string,
		planDigest: string,
	): Promise<unknown>;
}

export type AutonomousPhaseAdapter = (request: {
	principal: AutonomousPrincipal;
	phase: PhaseType;
	operationId: string;
	brief: string | null;
	plan: ValidatedPlan | null;
	approval: AutonomousApproval | null;
	shadowEvidenceDigest: string | null;
	deploymentReceiptDigest: string | null;
	budgetCents: number;
	stepLimit: number;
	toolSurface: readonly AutonomousTool[];
	signal: AbortSignal;
}) => Promise<unknown>;
const ReceiptBase = z
	.object({
		operationId: z.string().min(1).max(255),
		receiptId: Ref,
		costCents: z.number().int().nonnegative(),
		steps: z.number().int().nonnegative(),
	})
	.strict();
const PhaseReceipt = z.discriminatedUnion('phase', [
	ReceiptBase.extend({
		phase: z.literal('plan'),
		nodes: z.array(z.unknown()).min(1).max(50),
	}).strict(),
	ReceiptBase.extend({
		phase: z.literal('shadow'),
		planDigest: Digest,
		schemaEvidence: Digest,
		mockEvidence: Digest,
		shadowEvidence: Digest,
	}).strict(),
	ReceiptBase.extend({
		phase: z.literal('promote'),
		planDigest: Digest,
		shadowEvidenceDigest: Digest,
		applied: z.literal(true),
		deploymentDigest: Digest,
	}).strict(),
	ReceiptBase.extend({
		phase: z.literal('rollback'),
		planDigest: Digest,
		priorDeploymentReceiptDigest: Digest,
		rolledBack: z.literal(true),
		rollbackDigest: Digest,
	}).strict(),
]);
type PhaseResult = z.infer<typeof PhaseReceipt>;
type Job = FeatureStateRow<AutonomousNlExecPayload>;
function table(db: SqlQueryExecutor, name: string) {
	return qualifyNrj8nTable(db, name);
}
function repoFor(db: SqlQueryExecutor) {
	return new PostgresBatch16FeatureRepository<AutonomousNlExecPayload>(
		db,
		'nrj8n_autonomous_nl_exec_f80',
	);
}
function scope(principal: AutonomousPrincipal) {
	for (const value of [principal.tenantId, principal.actorId])
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			value.includes('\0') ||
			Buffer.byteLength(value, 'utf8') > 255
		)
			throw new AutonomousNlExecError(400, 'INVALID_SCOPE', 'Invalid execution scope.');
}
function requestDigest(secret: string, value: unknown) {
	if (!/^[a-f0-9]{64}$/i.test(secret)) throw new Error('Invalid autonomous vault key.');
	return createHmac('sha256', Buffer.from(secret, 'hex'))
		.update('nrj8n-f80-request:')
		.update(canonicalNrj8nJson(value))
		.digest('hex');
}
function event(tenantId: string, data: Omit<AutonomousNlExecPayload, 'cloudEvent'>) {
	return buildCloudEventEnvelope({
		type: AUTONOMOUS_NL_EXEC_EVENT_TYPE,
		source: '/nrj8n/autonomous',
		subject: data.requestDigest,
		tenantId,
		data: {
			executionStatus: data.executionStatus,
			phase: data.phase,
			spentCents: data.spentCents,
			reservedCents: data.reservedCents,
			stepsUsed: data.stepsUsed,
			requiresApproval: data.requiresApproval,
			hasPayment: data.hasPayment,
		},
	});
}
async function enqueue(db: SqlQueryExecutor, row: Job) {
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: row.tenantId,
		eventKey: `autonomous:${row.id}:v${row.version}`,
		topic: TOPIC,
		payload: { jobId: row.id, version: row.version, phase: row.payload.phase },
	});
}
async function lockJob(db: SqlQueryExecutor, tenantId: string, id: string) {
	const locked = await db.query(
		`SELECT id FROM ${table(db, 'nrj8n_autonomous_nl_exec_f80')} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
		[tenantId, id],
	);
	const row = await repoFor(db).findById(tenantId, id);
	if (locked.rowCount !== 1 || !row)
		throw new AutonomousNlExecError(404, 'EXECUTION_NOT_FOUND', 'Autonomous job not found.');
	return row;
}

export async function createAutonomousJobTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: AutonomousPrincipal,
	key: string,
	raw: CreateAutonomousNlExecInput,
	encryptionKey: string,
	authorize: AutonomousAuthorizer,
) {
	scope(principal);
	const input = CreateAutonomousNlExecSchema.parse(raw);
	const tools = [...new Set(input.mcpToolSurface)].sort();
	if (!(await authorize(principal, 'create', tools)))
		throw new AutonomousNlExecError(403, 'AUTONOMOUS_FORBIDDEN', 'Requested tool surface denied.');
	checkReservation(
		input.maxBudgetCents,
		0,
		0,
		input.maxLoopSteps,
		0,
		0,
		input.planningBudgetCents,
		input.planningSteps,
	);
	const digest = requestDigest(encryptionKey, {
		actorId: principal.actorId,
		...input,
		mcpToolSurface: tools,
	});
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.autonomous.create',
			idempotencyKey: key,
			request: { digest },
		},
		async (db) => {
			const repo = repoFor(db),
				prior = await repo.findByIdempotencyKey(principal.tenantId, key);
			if (prior) {
				if (prior.payload.requestDigest !== digest || prior.payload.createdBy !== principal.actorId)
					throw new AutonomousNlExecError(
						409,
						'IDEMPOTENCY_PAYLOAD_CONFLICT',
						'Autonomous key already belongs to another request.',
					);
				return { jobId: prior.id, version: prior.version, status: prior.payload.executionStatus };
			}
			const data: Omit<AutonomousNlExecPayload, 'cloudEvent'> = {
				createdBy: principal.actorId,
				requestDigest: digest,
				encryptedBrief: sealAutonomousData(
					encryptionKey,
					principal.tenantId,
					principal.actorId,
					key,
					'brief',
					input.naturalLanguageBrief,
				),
				mcpToolSurface: tools,
				requiresApproval: false,
				hasPayment: false,
				maxBudgetCents: input.maxBudgetCents,
				maxLoopSteps: input.maxLoopSteps,
				spentCents: 0,
				stepsUsed: 0,
				reservedCents: input.planningBudgetCents,
				reservedSteps: input.planningSteps,
				phase: 'plan',
				executionStatus: 'planning_queued',
				degradedFallbackUsed: false,
			};
			const created = await repo.createIdempotent({
				tenantId: principal.tenantId,
				idempotencyKey: key,
				createdBy: principal.actorId,
				payload: { ...data, cloudEvent: event(principal.tenantId, data) },
			});
			if (created.deduplicated)
				throw new AutonomousNlExecError(409, 'EXECUTION_CONFLICT', 'Autonomous job changed.');
			await enqueue(db, created.row);
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F80',
				entityId: created.row.id,
				action: 'plan_reserved',
				latencyMs: 0,
			});
			return { jobId: created.row.id, version: created.row.version, status: data.executionStatus };
		},
	);
}

async function getApproval(
	row: Job,
	principal: AutonomousPrincipal,
	id: string | undefined,
	policy: AutonomousPolicy,
) {
	if (!row.payload.requiresApproval) return null;
	if (!id || !row.payload.planDigest)
		throw new AutonomousNlExecError(
			403,
			'HITL_APPROVAL_REQUIRED',
			'Independent plan-bound approval required.',
		);
	try {
		return validateAutonomousApproval(
			await policy.resolveApproval(principal, id, row.payload.planDigest),
			row.tenantId,
			row.payload.createdBy,
			row.payload.planDigest,
			id,
		);
	} catch {
		throw new AutonomousNlExecError(
			403,
			'HITL_APPROVAL_DENIED',
			'Approval invalid, expired or not independent.',
		);
	}
}

export async function queueAutonomousPhaseTransaction(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: AutonomousPrincipal,
	id: string,
	key: string,
	raw: UpdateAutonomousNlExecInput,
	authorize: AutonomousAuthorizer,
	policy: AutonomousPolicy,
) {
	scope(principal);
	const input = UpdateAutonomousNlExecSchema.parse(raw);
	const prior = await repoFor(db).findById(principal.tenantId, id);
	if (
		!prior ||
		prior.payload.createdBy !== principal.actorId ||
		!(await authorize(principal, input.action, prior.payload.mcpToolSurface))
	)
		throw new AutonomousNlExecError(404, 'EXECUTION_NOT_FOUND', 'Autonomous job not found.');
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.autonomous.queue-phase',
			idempotencyKey: key,
			request: {
				id,
				version: input.version,
				action: input.action,
				reserveBudgetCents: input.reserveBudgetCents,
				reserveSteps: input.reserveSteps,
				approvalId: input.approvalId ?? null,
			},
		},
		async (transaction) => {
			const row = await lockJob(transaction, principal.tenantId, id),
				p = row.payload;
			if (
				p.createdBy !== principal.actorId ||
				row.version !== input.version ||
				p.phase !== null ||
				!(await authorize(principal, input.action, p.mcpToolSurface))
			)
				throw new AutonomousNlExecError(
					409,
					'EXECUTION_STATE_CONFLICT',
					'Job changed or phase is already pending.',
				);
			if (
				(input.action === 'shadow' && p.executionStatus !== 'planned') ||
				(input.action === 'promote' &&
					!['shadow_verified', 'awaiting_hitl'].includes(p.executionStatus)) ||
				(input.action === 'rollback' && p.executionStatus !== 'promoted')
			)
				throw new AutonomousNlExecError(
					409,
					'EXECUTION_STAGE_CONFLICT',
					'Prior verified phase is required.',
				);
			if (input.action !== 'shadow' && !p.shadowEvidenceDigest)
				throw new AutonomousNlExecError(
					409,
					'SHADOW_EVIDENCE_REQUIRED',
					'Verified shadow evidence missing.',
				);
			if (input.action === 'promote' && p.hasPayment)
				throw new AutonomousNlExecError(
					403,
					'PAYMENT_HANDOFF_REQUIRED',
					'Payment requires a dedicated human execution handoff; autonomous promotion forbidden.',
				);
			if (input.action !== 'shadow') await getApproval(row, principal, input.approvalId, policy);
			checkReservation(
				p.maxBudgetCents,
				p.spentCents,
				p.reservedCents,
				p.maxLoopSteps,
				p.stepsUsed,
				p.reservedSteps,
				input.reserveBudgetCents,
				input.reserveSteps,
			);
			const data: Omit<AutonomousNlExecPayload, 'cloudEvent'> = {
				...p,
				phase: input.action,
				reservedCents: input.reserveBudgetCents,
				reservedSteps: input.reserveSteps,
				executionStatus:
					input.action === 'shadow'
						? 'shadow_queued'
						: input.action === 'promote'
							? 'promotion_queued'
							: 'rollback_queued',
			};
			delete data.approvalId;
			if (input.approvalId) data.approvalId = input.approvalId;
			const updated = await repoFor(transaction).updateWithOptimisticLock({
				tenantId: row.tenantId,
				id,
				expectedVersion: row.version,
				payload: { ...data, cloudEvent: event(row.tenantId, data) },
			});
			await enqueue(transaction, updated);
			await new PostgresUsageLedgerRepository(transaction).append({
				tenantId: row.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F80',
				entityId: id,
				action: `${input.action}_reserved`,
				latencyMs: 0,
			});
			return { jobId: id, version: updated.version, status: data.executionStatus };
		},
	);
}

type Lease = { id: string; leaseId: string; jobId: string; version: number; phase: PhaseType };
type VerifiedOutcome =
	| {
			receiptDigest: string;
			cost: number;
			steps: number;
			plan?: ValidatedPlan;
			requiresApproval?: boolean;
			hasPayment?: boolean;
			shadowEvidenceDigest?: string;
			deploymentReceiptDigest?: string;
			approvalEvidenceDigest?: string;
	  }
	| { overBudget: true; receiptDigest: string; reportedCost: number; reportedSteps: number }
	| null;
function applyPhaseOutcome(
	row: Job,
	lease: Lease,
	outcome: NonNullable<VerifiedOutcome>,
	encryptionKey: string,
) {
	const p = row.payload;
	let data: Omit<AutonomousNlExecPayload, 'cloudEvent'>;
	if ('overBudget' in outcome) {
		data = { ...p, phase: null, executionStatus: 'budget_review', degradedFallbackUsed: true };
	} else {
		if (outcome.cost > p.reservedCents || outcome.steps > p.reservedSteps)
			throw new AutonomousNlExecError(
				409,
				'EXECUTION_BUDGET_CONFLICT',
				'Provider usage exceeds reservation.',
			);
		data = {
			...p,
			spentCents: p.spentCents + outcome.cost,
			stepsUsed: p.stepsUsed + outcome.steps,
			reservedCents: 0,
			reservedSteps: 0,
			phase: null,
		};
		if (lease.phase === 'plan' && outcome.plan) {
			data.encryptedPlan = sealAutonomousData(
				encryptionKey,
				row.tenantId,
				p.createdBy,
				row.idempotencyKey,
				'plan',
				canonicalNrj8nJson(outcome.plan.nodes),
			);
			data.planDigest = outcome.plan.planDigest;
			data.requiresApproval = outcome.requiresApproval === true;
			data.hasPayment = outcome.hasPayment === true;
			data.executionStatus = 'planned';
		} else if (lease.phase === 'shadow' && outcome.shadowEvidenceDigest) {
			data.shadowEvidenceDigest = outcome.shadowEvidenceDigest;
			data.executionStatus = p.requiresApproval ? 'awaiting_hitl' : 'shadow_verified';
		} else if (lease.phase === 'promote' && outcome.deploymentReceiptDigest) {
			if (p.requiresApproval && !outcome.approvalEvidenceDigest)
				throw new AutonomousNlExecError(
					403,
					'HITL_APPROVAL_DENIED',
					'Verified approval evidence missing.',
				);
			if (outcome.approvalEvidenceDigest)
				data.approvalEvidenceDigest = outcome.approvalEvidenceDigest;
			data.deploymentReceiptDigest = outcome.deploymentReceiptDigest;
			data.executionStatus = 'promoted';
		} else if (lease.phase === 'rollback' && outcome.deploymentReceiptDigest) {
			if (p.requiresApproval && !outcome.approvalEvidenceDigest)
				throw new AutonomousNlExecError(
					403,
					'HITL_APPROVAL_DENIED',
					'Verified rollback approval missing.',
				);
			if (outcome.approvalEvidenceDigest)
				data.approvalEvidenceDigest = outcome.approvalEvidenceDigest;
			data.deploymentReceiptDigest = outcome.deploymentReceiptDigest;
			data.executionStatus = 'rolled_back';
		} else
			throw new AutonomousNlExecError(
				409,
				'INVALID_PHASE_RESULT',
				'Verified phase evidence missing.',
			);
	}
	return data;
}
async function finishPhase(
	coordinator: Nrj8nMutationCoordinator,
	worker: AutonomousPrincipal,
	lease: Lease,
	outcome: VerifiedOutcome,
	encryptionKey: string,
) {
	return await coordinator.execute(
		{
			...worker,
			operation: 'nrj8n.autonomous.phase-outcome',
			idempotencyKey: sha256Canonical({ id: lease.id, leaseId: lease.leaseId }),
			request: { ...lease, receiptDigest: outcome?.receiptDigest ?? null },
		},
		async (db) => {
			const active = await db.query(
				`SELECT id FROM ${table(db, 'nrj8n_mutation_outbox')} WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4 AND delivered_at IS NULL
			AND lease_until>clock_timestamp() AND payload_json->>'jobId'=$5 AND (payload_json->>'version')::int=$6 AND payload_json->>'phase'=$7 FOR UPDATE`,
				[worker.tenantId, lease.id, lease.leaseId, TOPIC, lease.jobId, lease.version, lease.phase],
			);
			if (active.rowCount !== 1)
				throw new AutonomousNlExecError(
					409,
					'EXECUTION_LEASE_LOST',
					'Execution phase lease expired.',
				);
			const row = await lockJob(db, worker.tenantId, lease.jobId),
				p = row.payload;
			if (row.version !== lease.version || p.phase !== lease.phase)
				throw new AutonomousNlExecError(
					409,
					'EXECUTION_STAGE_CONFLICT',
					'Execution phase changed.',
				);
			const outbox = new PostgresNrj8nOutbox(db);
			if (!outcome) {
				if (!(await outbox.retry(worker.tenantId, lease.id, lease.leaseId, 5)))
					throw new AutonomousNlExecError(
						409,
						'EXECUTION_LEASE_LOST',
						'Execution phase lease expired.',
					);
				// Reservation stays held across lost/malformed provider receipts. Never
				// assume a failed request was free or reserve another concurrent charge.
				return {
					jobId: row.id,
					status: p.executionStatus,
					spentCents: p.spentCents,
					reservedCents: p.reservedCents,
				};
			}
			if (!(await outbox.complete(worker.tenantId, lease.id, lease.leaseId)))
				throw new AutonomousNlExecError(
					409,
					'EXECUTION_LEASE_LOST',
					'Execution phase lease expired.',
				);
			const data = applyPhaseOutcome(row, lease, outcome, encryptionKey);
			await db.query(
				`INSERT INTO ${table(db, 'nrj8n_autonomous_phase_receipts_f80')}(tenant_id,job_id,phase_version,phase,receipt_digest,status,cost_cents,steps,approval_digest)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				[
					row.tenantId,
					row.id,
					row.version,
					lease.phase,
					outcome.receiptDigest,
					'overBudget' in outcome ? 'budget_review' : 'verified',
					'overBudget' in outcome ? outcome.reportedCost : outcome.cost,
					'overBudget' in outcome ? outcome.reportedSteps : outcome.steps,
					'overBudget' in outcome ? null : (outcome.approvalEvidenceDigest ?? null),
				],
			);
			const updated = await repoFor(db).updateWithOptimisticLock({
				tenantId: row.tenantId,
				id: row.id,
				expectedVersion: row.version,
				payload: { ...data, cloudEvent: event(row.tenantId, data) },
			});
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: row.tenantId,
				actorId: worker.actorId,
				featureId: 'R03-F80',
				entityId: row.id,
				action: `phase_${data.executionStatus}`,
				latencyMs: 0,
			});
			return {
				jobId: row.id,
				status: updated.payload.executionStatus,
				spentCents: updated.payload.spentCents,
				reservedCents: updated.payload.reservedCents,
			};
		},
	);
}

async function verifyPhaseResponse(
	raw: unknown,
	operationId: string,
	phase: PhaseType,
	p: AutonomousNlExecPayload,
	approval: AutonomousApproval | null,
	requester: AutonomousPrincipal,
	policy: AutonomousPolicy,
	controller: AbortController,
): Promise<VerifiedOutcome> {
	const response: PhaseResult = PhaseReceipt.parse(raw);
	if (response.operationId !== operationId || response.phase !== phase) return null;
	const receiptDigest = sha256Canonical(response);
	if (response.costCents > p.reservedCents || response.steps > p.reservedSteps) {
		return {
			overBudget: true,
			receiptDigest,
			reportedCost: response.costCents,
			reportedSteps: response.steps,
		};
	}
	const base = {
		receiptDigest,
		cost: response.costCents,
		steps: response.steps,
		...(approval ? { approvalEvidenceDigest: sha256Canonical(approval) } : {}),
	};
	if (response.phase === 'plan') {
		const validated = validateAutonomousPlan(response.nodes, p.mcpToolSurface, p.maxLoopSteps);
		const effects = derivePlanEffects(validated, await policy.classify(requester, validated));
		if (controller.signal.aborted) return null;
		return { ...base, plan: validated, ...effects };
	} else {
		if (response.planDigest !== p.planDigest) return null;
		if (response.phase === 'shadow')
			return {
				...base,
				shadowEvidenceDigest: sha256Canonical({
					schema: response.schemaEvidence,
					mock: response.mockEvidence,
					shadow: response.shadowEvidence,
				}),
			};
		else if (
			response.phase === 'promote' &&
			response.shadowEvidenceDigest === p.shadowEvidenceDigest
		)
			return { ...base, deploymentReceiptDigest: receiptDigest };
		else if (
			response.phase === 'rollback' &&
			response.priorDeploymentReceiptDigest === p.deploymentReceiptDigest
		)
			return { ...base, deploymentReceiptDigest: receiptDigest };
	}
	return null;
}
/** Trusted phase adapter must reserve/limit actual provider costs and steps
 * upstream, invoke scoped credentials/DLP, and deduplicate stable operation IDs.
 * No automatic payment execution or external writes without independent plan approval.
 */
export async function dispatchAutonomousPhase(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	worker: AutonomousPrincipal,
	encryptionKey: string,
	authorize: AutonomousAuthorizer,
	policy: AutonomousPolicy,
	run: AutonomousPhaseAdapter,
) {
	scope(worker);
	const claims = await new PostgresNrj8nOutbox(db).claim(worker.tenantId, 1, 60, TOPIC);
	for (const claim of claims) {
		const d = claim.payload;
		if (
			!d ||
			typeof d !== 'object' ||
			Array.isArray(d) ||
			typeof d.jobId !== 'string' ||
			typeof d.version !== 'number' ||
			!Phase.safeParse(d.phase).success
		)
			throw new AutonomousNlExecError(409, 'INVALID_PHASE_INTENT', 'Invalid phase intent.');
		const phase = Phase.parse(d.phase),
			row = await repoFor(db).findById(worker.tenantId, d.jobId);
		if (!row || row.version !== d.version || row.payload.phase !== phase)
			throw new AutonomousNlExecError(409, 'EXECUTION_STAGE_CONFLICT', 'Phase changed.');
		const p = row.payload,
			requester = { tenantId: row.tenantId, actorId: p.createdBy },
			operationId = `autonomous:${row.id}:v${row.version}`;
		const controller = new AbortController();
		let timer: ReturnType<typeof setTimeout> | undefined,
			outcome: VerifiedOutcome = null;
		try {
			await Promise.race([
				(async () => {
					if (
						!(await authorize(worker, 'run', p.mcpToolSurface)) ||
						!(await authorize(requester, phase === 'plan' ? 'create' : phase, p.mcpToolSurface))
					)
						return;
					let brief: string | null = null;
					if (phase === 'plan') {
						const original = openAutonomousData(
							encryptionKey,
							row.tenantId,
							p.createdBy,
							row.idempotencyKey,
							'brief',
							p.encryptedBrief,
						);
						brief = await policy.prepareBrief(requester, original);
						if (
							typeof brief !== 'string' ||
							!brief.trim() ||
							Buffer.byteLength(brief, 'utf8') > 16_000
						)
							return;
					}
					let plan: ValidatedPlan | null = null,
						approval: AutonomousApproval | null = null;
					if (phase !== 'plan') {
						if (!p.encryptedPlan || !p.planDigest) return;
						plan = validateAutonomousPlan(
							JSON.parse(
								openAutonomousData(
									encryptionKey,
									row.tenantId,
									p.createdBy,
									row.idempotencyKey,
									'plan',
									p.encryptedPlan,
								),
							),
							p.mcpToolSurface,
							p.maxLoopSteps,
						);
						if (plan.planDigest !== p.planDigest) return;
						const effects = derivePlanEffects(plan, await policy.classify(requester, plan));
						// Never accept a newly escalated effect classification implicitly.
						if (
							effects.requiresApproval !== p.requiresApproval ||
							effects.hasPayment !== p.hasPayment
						)
							return;
						if (phase === 'promote' && effects.hasPayment) return;
						if (phase === 'promote' || phase === 'rollback')
							approval = await getApproval(row, requester, p.approvalId, policy);
					}
					if (controller.signal.aborted) return;
					const raw = await run({
						principal: requester,
						phase,
						operationId,
						brief,
						plan,
						approval,
						shadowEvidenceDigest: p.shadowEvidenceDigest ?? null,
						deploymentReceiptDigest: p.deploymentReceiptDigest ?? null,
						budgetCents: p.reservedCents,
						stepLimit: p.reservedSteps,
						toolSurface: p.mcpToolSurface,
						signal: controller.signal,
					});
					if (controller.signal.aborted) return;
					outcome = await verifyPhaseResponse(
						raw,
						operationId,
						phase,
						p,
						approval,
						requester,
						policy,
						controller,
					);
				})(),
				new Promise<void>((_resolve, reject) => {
					timer = setTimeout(() => {
						controller.abort();
						reject(new Error('Autonomous adapter deadline exceeded.'));
					}, 20_000);
				}),
			]);
		} catch {
			/* Do not clear held budget or fabricate an approval/provider result. */
		} finally {
			if (timer !== undefined) clearTimeout(timer);
		}
		return await finishPhase(
			coordinator,
			worker,
			{ id: claim.id, leaseId: claim.leaseId, jobId: row.id, version: row.version, phase },
			outcome,
			encryptionKey,
		);
	}
	return null;
}
export class AutonomousNlExecutionService {
	constructor(private readonly repo: PostgresBatch16FeatureRepository<AutonomousNlExecPayload>) {}
	async list(tenantId: string, limit = 50) {
		return await this.repo.listByTenant(tenantId, limit);
	}
	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}
	async remove(tenantId: string, id: string): Promise<boolean> {
		if (!(await this.repo.findById(tenantId, id))) return false;
		throw new AutonomousNlExecError(
			409,
			'EXECUTION_HISTORY_IMMUTABLE',
			'Execution receipt history cannot be deleted.',
		);
	}
}
