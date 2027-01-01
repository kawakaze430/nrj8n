import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	evaluateAdmission,
	verifyStepQuote,
	verifyStepReceipt,
	verifyHaltReceipt,
	validateBreakerLimits,
	formatRunawaySseFrame,
	type BreakerLimits,
	type BreakerCounters,
	type TenantBudgetCounters,
	type StepQuote,
	type StepReceipt,
	type HaltReceipt,
} from './r03-f44-breaker-policy';

export const RUNAWAY_BREAKER_EVENT_TYPE =
	'com.kestrel.r03.runtime_runaway_loop_dollar_token_circuit_breaker.v1';
const identity = z.string().regex(/^[a-zA-Z0-9_.:-]{1,128}$/);
export const CreateRunawayBreakerSchema = z.object({ executionId: identity }).strict();
export const UpdateRunawayBreakerSchema = z
	.object({ action: z.enum(['check_deadline', 'observe_halt']) })
	.strict();
export type CreateRunawayBreakerInput = z.infer<typeof CreateRunawayBreakerSchema>;
export type UpdateRunawayBreakerInput = z.infer<typeof UpdateRunawayBreakerSchema>;
type Principal = { tenantId: string; actorId: string };
type Action =
	| 'create'
	| 'read'
	| 'admit'
	| 'start'
	| 'settle'
	| 'cancel_step'
	| 'check_deadline'
	| 'observe_halt';
export interface RuntimePolicy {
	tenantId: string;
	executionId: string;
	limits: BreakerLimits;
	tenantLimitMicros: number;
	tenantLimitTokens: number;
	alertChannel: 'slack' | 'email-r25' | 'webhook';
}
export type RunawayAuthorizer = (
	p: Principal,
	executionId: string,
	action: Action,
) => Promise<boolean>;
export type RuntimePolicyProvider = (
	p: Principal,
	executionId: string,
	utcDay: string,
) => Promise<RuntimePolicy | null>;
export type RuntimeStepQuoteProvider = (
	p: Principal,
	executionId: string,
	stepId: string,
) => Promise<StepQuote | null>;
export interface RuntimeReceiptProvider {
	readStep(
		p: Principal,
		executionId: string,
		stepId: string,
		admissionId: string,
		receiptId: string,
	): Promise<StepReceipt | null>;
	readHalt(
		p: Principal,
		executionId: string,
		tripId: string,
		receiptId: string,
	): Promise<HaltReceipt | null>;
}
type Status = 'monitoring' | 'suspend_requested' | 'suspended';
type StepStatus = 'reserved' | 'started' | 'settled' | 'cancelled' | 'overage';
export interface RunawayBreakerPayload {
	executionId: string;
	limits: BreakerLimits;
	alertChannel: RuntimePolicy['alertChannel'];
}
interface ExecutionRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: Status;
	version: number;
	payload_json: RunawayBreakerPayload;
	started_at_ms: string | number;
	deadline_at_ms: string | number;
	steps: number;
	spent_micros: string | number;
	reserved_micros: string | number;
	used_tokens: string | number;
	reserved_tokens: string | number;
	audit_checksum: string;
	trip_id: string | null;
	tripped_at_ms: string | number | null;
	halt_reason: string | null;
	halt_receipt_json: ReturnType<typeof verifyHaltReceipt> | null;
}
interface StepRow extends Record<string, unknown> {
	step_id: string;
	admission_id: string;
	status: StepStatus;
	quote_json: StepQuote;
	quote_digest: string;
	budget_day: string | Date;
	started_at_ms: string | number | null;
	permit_deadline_ms: string | number | null;
	receipt_json: ReturnType<typeof verifyStepReceipt> | null;
}
interface BudgetRow extends Record<string, unknown> {
	spent_micros: string | number;
	reserved_micros: string | number;
	used_tokens: string | number;
	reserved_tokens: string | number;
}
export class RunawayBreakerError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'RunawayBreakerError';
	}
}
const executions = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_runaway_circuit_breakers_f44');
const steps = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_breaker_steps_f44');
const budgets = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_breaker_tenant_budget_f44');
const checksum = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const dayNow = () => new Date().toISOString().slice(0, 10);
function sqlDay(day: string | Date) {
	return day instanceof Date ? day.toISOString().slice(0, 10) : day.slice(0, 10);
}
function counters(r: ExecutionRow): BreakerCounters {
	return {
		steps: r.steps,
		spentMicros: Number(r.spent_micros),
		reservedMicros: Number(r.reserved_micros),
		usedTokens: Number(r.used_tokens),
		reservedTokens: Number(r.reserved_tokens),
	};
}
function dto(r: ExecutionRow) {
	return {
		id: r.id,
		executionId: r.payload_json.executionId,
		status: r.status,
		version: r.version,
		deadlineAtMs: Number(r.deadline_at_ms),
		counters: { ...counters(r) },
		tripId: r.trip_id,
		haltReason: r.halt_reason,
		haltReceipt: r.halt_receipt_json ? { ...r.halt_receipt_json } : null,
	};
}
async function find(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const res = await db.query<ExecutionRow>(
		`SELECT * FROM ${executions(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	return res.rows[0] ?? null;
}
async function findStep(db: SqlQueryExecutor, p: Principal, id: string, stepId: string) {
	const res = await db.query<StepRow>(
		`SELECT * FROM ${steps(db)} WHERE tenant_id=$1 AND breaker_id=$2 AND step_id=$3`,
		[p.tenantId, id, stepId],
	);
	return res.rows[0] ?? null;
}
async function clockMs(db: SqlQueryExecutor) {
	const res = await db.query<{ now_ms: string | number }>(
		'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms',
	);
	const now = Number(res.rows[0]?.now_ms);
	if (!Number.isSafeInteger(now) || now < 1) throw new Error('Database clock unavailable.');
	return now;
}
async function audit(db: SqlQueryExecutor, p: Principal, id: string, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F44',
		entityId: id,
		action,
		latencyMs: 0,
	});
}
async function record(db: SqlQueryExecutor, p: Principal, row: ExecutionRow, action: string) {
	await audit(db, p, row.id, action);
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f44:' + row.id + ':' + row.version,
		topic: RUNAWAY_BREAKER_EVENT_TYPE,
		payload: {
			breakerId: row.id,
			executionId: row.payload_json.executionId,
			version: row.version,
			status: row.status,
			tripId: row.trip_id,
			haltReason: row.halt_reason,
			action,
			alertChannel: row.payload_json.alertChannel,
			stateDigest: row.audit_checksum,
		},
	});
}
async function lockBudget(
	db: SqlQueryExecutor,
	p: Principal,
	day: string,
	policy: RuntimePolicy,
): Promise<TenantBudgetCounters> {
	await db.query(
		`INSERT INTO ${budgets(db)}(tenant_id,budget_day,spent_micros,reserved_micros,used_tokens,reserved_tokens)
	 VALUES($1,$2::date,0,0,0,0) ON CONFLICT(tenant_id,budget_day) DO NOTHING`,
		[p.tenantId, day],
	);
	const res = await db.query<BudgetRow>(
		`SELECT * FROM ${budgets(db)} WHERE tenant_id=$1 AND budget_day=$2::date FOR UPDATE`,
		[p.tenantId, day],
	);
	if (!res.rows[0]) throw new Error('Tenant runtime budget unavailable.');
	const b = res.rows[0];
	return {
		spentMicros: Number(b.spent_micros),
		reservedMicros: Number(b.reserved_micros),
		usedTokens: Number(b.used_tokens),
		reservedTokens: Number(b.reserved_tokens),
		limitMicros: policy.tenantLimitMicros,
		limitTokens: policy.tenantLimitTokens,
	};
}
async function budgetReview(db: SqlQueryExecutor, p: Principal, day: string) {
	const res = await db.query(
		`SELECT step_id FROM ${steps(db)} WHERE tenant_id=$1 AND budget_day=$2::date AND status='overage' LIMIT 1`,
		[p.tenantId, day],
	);
	return res.rowCount > 0;
}
function effective(row: ExecutionRow, policy: RuntimePolicy) {
	const initial = row.payload_json.limits,
		current = policy.limits;
	const limits: BreakerLimits = {
		maxSteps: Math.min(initial.maxSteps, current.maxSteps),
		maxDepth: Math.min(initial.maxDepth, current.maxDepth),
		maxWallClockMs: Math.min(initial.maxWallClockMs, current.maxWallClockMs),
		maxSpendMicros: Math.min(initial.maxSpendMicros, current.maxSpendMicros),
		maxTokens: Math.min(initial.maxTokens, current.maxTokens),
	};
	return {
		limits,
		deadline: Math.min(
			Number(row.deadline_at_ms),
			Number(row.started_at_ms) + limits.maxWallClockMs,
		),
	};
}
async function trip(
	db: SqlQueryExecutor,
	p: Principal,
	row: ExecutionRow,
	reason: string,
	now: number,
) {
	if (row.status !== 'monitoring') return row;
	const tripId = randomUUID();
	const res = await db.query<ExecutionRow>(
		`UPDATE ${executions(db)} SET status='suspend_requested',trip_id=$3,tripped_at_ms=$4,halt_reason=$5,
	 audit_checksum=$6,version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND status='monitoring' RETURNING *`,
		[
			p.tenantId,
			row.id,
			tripId,
			now,
			reason,
			checksum({ previous: row.audit_checksum, tripId, now, reason, version: row.version + 1 }),
		],
	);
	if (!res.rows[0]) throw new Error('Breaker trip failed.');
	await record(db, p, res.rows[0], 'runaway_suspend_requested');
	// The outbox requests an actual execution-engine stop and alert adapter.
	// This state does not claim that the engine already stopped.
	return res.rows[0];
}

/** Single pre-effect admission authority. Real runtime must enforce the
 * returned permit and stable admissionId at every step/provider boundary. */
export class RunawayBreakerService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: RunawayAuthorizer,
		private readonly resolvePolicy: RuntimePolicyProvider,
		private readonly resolveStepQuote: RuntimeStepQuoteProvider,
		private readonly receipts: RuntimeReceiptProvider,
	) {}
	private async access(p: Principal, executionId: string, action: Action) {
		if (!p.tenantId || !p.actorId || !(await this.authorize(p, executionId, action)))
			throw new RunawayBreakerError(403, 'BREAKER_ACCESS_DENIED', 'Runtime breaker access denied.');
	}
	private async policy(p: Principal, executionId: string, day: string) {
		const value = await this.resolvePolicy(p, executionId, day);
		if (
			!value ||
			value.tenantId !== p.tenantId ||
			value.executionId !== executionId ||
			!Number.isSafeInteger(value.tenantLimitMicros) ||
			value.tenantLimitMicros < 0 ||
			value.tenantLimitMicros > 1_000_000_000_000 ||
			!Number.isSafeInteger(value.tenantLimitTokens) ||
			value.tenantLimitTokens < 0 ||
			value.tenantLimitTokens > 1_000_000_000_000 ||
			!['slack', 'email-r25', 'webhook'].includes(value.alertChannel)
		)
			throw new RunawayBreakerError(
				503,
				'BREAKER_POLICY_UNAVAILABLE',
				'Runtime policy unavailable.',
			);
		validateBreakerLimits(value.limits);
		const { maxSteps, maxDepth, maxWallClockMs, maxSpendMicros, maxTokens } = value.limits;
		return {
			tenantId: value.tenantId,
			executionId: value.executionId,
			limits: { maxSteps, maxDepth, maxWallClockMs, maxSpendMicros, maxTokens },
			tenantLimitMicros: value.tenantLimitMicros,
			tenantLimitTokens: value.tenantLimitTokens,
			alertChannel: value.alertChannel,
		};
	}
	private async quote(p: Principal, executionId: string, stepId: string) {
		const value = await this.resolveStepQuote(p, executionId, stepId);
		if (!value)
			throw new RunawayBreakerError(
				403,
				'BREAKER_STEP_QUOTE_REQUIRED',
				'Trusted step quote required.',
			);
		return verifyStepQuote(p.tenantId, executionId, stepId, value);
	}
	async create(p: Principal, idempotencyKey: string, raw: unknown) {
		const { executionId } = CreateRunawayBreakerSchema.parse(raw);
		await this.access(p, executionId, 'create');
		const policy = await this.policy(p, executionId, dayNow());
		const payload = {
			executionId,
			limits: { ...policy.limits },
			alertChannel: policy.alertChannel,
		};
		return await this.coordinator.execute(
			{ ...p, operation: 'f44.create', idempotencyKey, request: { executionId } },
			async (db) => {
				const id = randomUUID(),
					now = await clockMs(db);
				const res = await db.query<ExecutionRow>(
					`INSERT INTO ${executions(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum,started_at_ms,deadline_at_ms)
			 VALUES($1,$2,$3,'monitoring',$4::jsonb,$5,$6,$7) ON CONFLICT(tenant_id,execution_id) DO NOTHING RETURNING *`,
					[
						id,
						p.tenantId,
						id,
						canonicalNrj8nJson(payload),
						checksum(payload),
						now,
						now + policy.limits.maxWallClockMs,
					],
				);
				if (!res.rows[0])
					throw new RunawayBreakerError(
						409,
						'BREAKER_EXISTS',
						'Execution already has a runtime breaker.',
					);
				await record(db, p, res.rows[0], 'runaway_breaker_created');
				return dto(res.rows[0]);
			},
		);
	}
	async getById(p: Principal, id: string) {
		const row = await find(this.db, p, id);
		if (!row) return null;
		await this.access(p, row.payload_json.executionId, 'read');
		return dto(row);
	}
	async admit(p: Principal, id: string, idempotencyKey: string, rawStepId: unknown) {
		const stepId = identity.parse(rawStepId),
			visible = await find(this.db, p, id);
		if (!visible) return null;
		const executionId = visible.payload_json.executionId,
			day = dayNow();
		await this.access(p, executionId, 'admit');
		const quote = await this.quote(p, executionId, stepId),
			policy = await this.policy(p, executionId, day),
			quoteDigest = checksum(quote);
		return await this.coordinator.execute(
			{ ...p, operation: 'f44.admit', idempotencyKey, request: { id, stepId, quoteDigest } },
			async (db) => {
				const row = await find(db, p, id, true);
				if (!row) throw new Error('Runtime breaker disappeared.');
				const previous = await findStep(db, p, id, stepId);
				if (previous) {
					if (previous.quote_digest !== quoteDigest)
						throw new RunawayBreakerError(
							409,
							'BREAKER_STEP_CONFLICT',
							'Step already admitted with another quote.',
						);
					return {
						allowed: row.status === 'monitoring' && previous.status === 'reserved',
						reason:
							previous.status === 'reserved'
								? row.status === 'monitoring'
									? null
									: 'execution_suspended'
								: 'step_already_started',
						admissionId: previous.admission_id,
						deadlineAtMs: Number(row.deadline_at_ms),
					};
				}
				const now = await clockMs(db),
					effectivePolicy = effective(row, policy),
					budget = await lockBudget(db, p, day, policy);
				const decision = (await budgetReview(db, p, day))
					? { allowed: false, reason: 'tenant_budget_review' }
					: evaluateAdmission(
							effectivePolicy.limits,
							counters(row),
							budget,
							quote,
							now,
							effectivePolicy.deadline,
							row.status,
						);
				if (!decision.allowed) {
					await trip(db, p, row, decision.reason ?? 'ceiling_exceeded', now);
					return {
						allowed: false,
						reason: decision.reason ?? 'ceiling_exceeded',
						admissionId: null,
						deadlineAtMs: effectivePolicy.deadline,
					};
				}
				const admissionId = randomUUID();
				await db.query(
					`INSERT INTO ${steps(db)}(tenant_id,breaker_id,step_id,admission_id,status,quote_json,quote_digest,budget_day)
			 VALUES($1,$2,$3,$4,'reserved',$5::jsonb,$6,$7::date)`,
					[p.tenantId, id, stepId, admissionId, canonicalNrj8nJson(quote), quoteDigest, day],
				);
				await db.query(
					`UPDATE ${budgets(db)} SET reserved_micros=reserved_micros+$3,reserved_tokens=reserved_tokens+$4
			 WHERE tenant_id=$1 AND budget_day=$2::date`,
					[p.tenantId, day, quote.maxSpendMicros, quote.maxTokens],
				);
				const updated = await db.query<ExecutionRow>(
					`UPDATE ${executions(db)} SET steps=steps+1,reserved_micros=reserved_micros+$3,reserved_tokens=reserved_tokens+$4,
			 audit_checksum=$5,version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 RETURNING *`,
					[
						p.tenantId,
						id,
						quote.maxSpendMicros,
						quote.maxTokens,
						checksum({
							previous: row.audit_checksum,
							quoteDigest,
							admissionId,
							version: row.version + 1,
						}),
					],
				);
				if (!updated.rows[0]) throw new Error('Runtime admission update failed.');
				await record(db, p, updated.rows[0], 'runaway_step_reserved');
				return { allowed: true, reason: null, admissionId, deadlineAtMs: effectivePolicy.deadline };
			},
		);
	}
	async startStep(
		p: Principal,
		id: string,
		stepId: string,
		admissionId: string,
		idempotencyKey: string,
	) {
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		const executionId = visible.payload_json.executionId;
		await this.access(p, executionId, 'start');
		const prior = await findStep(this.db, p, id, stepId);
		if (!prior || prior.admission_id !== admissionId)
			throw new RunawayBreakerError(404, 'BREAKER_PERMIT_MISSING', 'Step permit unavailable.');
		const day = sqlDay(prior.budget_day),
			currentQuote = await this.quote(p, executionId, stepId),
			policy = await this.policy(p, executionId, day);
		return await this.coordinator.execute(
			{ ...p, operation: 'f44.start', idempotencyKey, request: { id, stepId, admissionId } },
			async (db) => {
				const row = await find(db, p, id, true),
					step = await findStep(db, p, id, stepId);
				if (!row || !step || step.admission_id !== admissionId || step.status !== 'reserved')
					return {
						allowed: false,
						reason: 'permit_not_reserved',
						admissionId,
						deadlineAtMs: null,
						maxSpendMicros: null,
						maxTokens: null,
						scopeDigest: null,
					};
				const now = await clockMs(db),
					b = await lockBudget(db, p, day, policy),
					c = counters(row),
					q = step.quote_json,
					limits = effective(row, policy);
				const check =
					checksum(currentQuote) !== step.quote_digest || day !== dayNow()
						? { allowed: false, reason: 'stale_step_quote' }
						: (await budgetReview(db, p, day))
							? { allowed: false, reason: 'tenant_budget_review' }
							: evaluateAdmission(
									limits.limits,
									{
										...c,
										steps: c.steps - 1,
										reservedMicros: c.reservedMicros - q.maxSpendMicros,
										reservedTokens: c.reservedTokens - q.maxTokens,
									},
									{
										...b,
										reservedMicros: b.reservedMicros - q.maxSpendMicros,
										reservedTokens: b.reservedTokens - q.maxTokens,
									},
									q,
									now,
									limits.deadline,
									row.status,
								);
				if (!check.allowed) {
					await trip(db, p, row, check.reason ?? 'ceiling_exceeded', now);
					return {
						allowed: false,
						reason: check.reason,
						admissionId,
						deadlineAtMs: null,
						maxSpendMicros: null,
						maxTokens: null,
						scopeDigest: null,
					};
				}
				const deadlineAtMs = Math.min(limits.deadline, now + q.maxDurationMs);
				const started = await db.query(
					`UPDATE ${steps(db)} SET status='started',started_at_ms=$4,permit_deadline_ms=$5
			 WHERE tenant_id=$1 AND breaker_id=$2 AND step_id=$3 AND status='reserved' RETURNING step_id`,
					[p.tenantId, id, stepId, now, deadlineAtMs],
				);
				if (started.rowCount !== 1) throw new Error('Step permit start conflict.');
				await audit(db, p, id, 'runaway_step_started');
				return {
					allowed: true,
					reason: null,
					admissionId,
					deadlineAtMs,
					maxSpendMicros: q.maxSpendMicros,
					maxTokens: q.maxTokens,
					scopeDigest: q.scopeDigest,
				};
			},
		);
	}
	async settle(
		p: Principal,
		id: string,
		stepId: string,
		admissionId: string,
		receiptId: string,
		idempotencyKey: string,
	) {
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		const executionId = visible.payload_json.executionId;
		await this.access(p, executionId, 'settle');
		const prior = await findStep(this.db, p, id, stepId);
		if (
			!prior ||
			prior.admission_id !== admissionId ||
			prior.started_at_ms === null ||
			prior.permit_deadline_ms === null
		)
			throw new RunawayBreakerError(
				404,
				'BREAKER_PERMIT_MISSING',
				'Started step permit unavailable.',
			);
		const receipt = await this.receipts.readStep(p, executionId, stepId, admissionId, receiptId);
		if (!receipt || receipt.receiptId !== receiptId)
			throw new RunawayBreakerError(
				404,
				'BREAKER_RECEIPT_MISSING',
				'Actual runtime receipt unavailable.',
			);
		const settlement = verifyStepReceipt(
				prior.quote_json,
				admissionId,
				Number(prior.started_at_ms),
				Number(prior.permit_deadline_ms),
				receipt,
				Date.now(),
			),
			receiptDigest = checksum(settlement);
		const day = sqlDay(prior.budget_day);
		let policyUnavailable = false,
			policy: RuntimePolicy;
		try {
			policy = await this.policy(p, executionId, day);
		} catch {
			policyUnavailable = true;
			policy = {
				tenantId: p.tenantId,
				executionId,
				limits: visible.payload_json.limits,
				tenantLimitMicros: 0,
				tenantLimitTokens: 0,
				alertChannel: visible.payload_json.alertChannel,
			};
		}
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f44.settle',
				idempotencyKey,
				request: { id, stepId, admissionId, receiptDigest },
			},
			async (db) => {
				const row = await find(db, p, id, true),
					step = await findStep(db, p, id, stepId);
				if (!row || !step || step.admission_id !== admissionId || step.status !== 'started')
					throw new RunawayBreakerError(
						409,
						'BREAKER_SETTLEMENT_CONFLICT',
						'Step already settled or changed.',
					);
				await lockBudget(db, p, day, policy);
				const q = step.quote_json,
					overage =
						settlement.overReservedMicros > 0 ||
						settlement.overReservedTokens > 0 ||
						settlement.overWallClock;
				const settled = await db.query(
					`UPDATE ${steps(db)} SET status=$4,receipt_json=$5::jsonb,receipt_digest=$6
			 WHERE tenant_id=$1 AND breaker_id=$2 AND step_id=$3 AND status='started' RETURNING step_id`,
					[
						p.tenantId,
						id,
						stepId,
						overage ? 'overage' : 'settled',
						canonicalNrj8nJson(settlement),
						receiptDigest,
					],
				);
				if (settled.rowCount !== 1) throw new Error('Step settlement conflict.');
				const budget = await db.query(
					`UPDATE ${budgets(db)} SET reserved_micros=reserved_micros-$3,reserved_tokens=reserved_tokens-$4,spent_micros=spent_micros+$5,used_tokens=used_tokens+$6
			 WHERE tenant_id=$1 AND budget_day=$2::date AND reserved_micros>=$3 AND reserved_tokens>=$4 RETURNING tenant_id`,
					[
						p.tenantId,
						day,
						q.maxSpendMicros,
						q.maxTokens,
						settlement.actualSpendMicros,
						settlement.actualTokens,
					],
				);
				if (budget.rowCount !== 1) throw new Error('Tenant reservation disappeared.');
				const updated = await db.query<ExecutionRow>(
					`UPDATE ${executions(db)} SET reserved_micros=reserved_micros-$3,reserved_tokens=reserved_tokens-$4,
			 spent_micros=spent_micros+$5,used_tokens=used_tokens+$6,audit_checksum=$7,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 AND reserved_micros>=$3 AND reserved_tokens>=$4 RETURNING *`,
					[
						p.tenantId,
						id,
						q.maxSpendMicros,
						q.maxTokens,
						settlement.actualSpendMicros,
						settlement.actualTokens,
						checksum({ previous: row.audit_checksum, receiptDigest, version: row.version + 1 }),
					],
				);
				if (!updated.rows[0]) throw new Error('Execution reservation disappeared.');
				let current = updated.rows[0];
				await record(db, p, current, 'runaway_step_settled');
				const limits = effective(current, policy),
					currentCounters = counters(current),
					now = await clockMs(db);
				const overBudgetSpendMicros = Math.max(
					0,
					currentCounters.spentMicros - limits.limits.maxSpendMicros,
				);
				if (
					policyUnavailable ||
					overage ||
					overBudgetSpendMicros > 0 ||
					currentCounters.usedTokens > limits.limits.maxTokens ||
					now >= limits.deadline
				) {
					current = await trip(
						db,
						p,
						current,
						policyUnavailable
							? 'runtime_policy_unavailable'
							: overage
								? 'provider_hard_limit_overage'
								: overBudgetSpendMicros > 0
									? 'execution_spend_ceiling'
									: currentCounters.usedTokens > limits.limits.maxTokens
										? 'execution_token_ceiling'
										: 'wall_clock_ceiling',
						now,
					);
				}
				return { ...dto(current), stepReceipt: settlement, overBudgetSpendMicros };
			},
		);
	}
	async cancelStep(
		p: Principal,
		id: string,
		stepId: string,
		admissionId: string,
		idempotencyKey: string,
	) {
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.access(p, visible.payload_json.executionId, 'cancel_step');
		const prior = await findStep(this.db, p, id, stepId);
		if (!prior || prior.admission_id !== admissionId)
			throw new RunawayBreakerError(404, 'BREAKER_PERMIT_MISSING', 'Step permit unavailable.');
		const day = sqlDay(prior.budget_day),
			policy: RuntimePolicy = {
				tenantId: p.tenantId,
				executionId: visible.payload_json.executionId,
				limits: visible.payload_json.limits,
				tenantLimitMicros: 0,
				tenantLimitTokens: 0,
				alertChannel: visible.payload_json.alertChannel,
			};
		return await this.coordinator.execute(
			{ ...p, operation: 'f44.cancel-step', idempotencyKey, request: { id, stepId, admissionId } },
			async (db) => {
				const row = await find(db, p, id, true),
					step = await findStep(db, p, id, stepId);
				if (!row || !step || step.admission_id !== admissionId || step.status !== 'reserved')
					throw new RunawayBreakerError(
						409,
						'BREAKER_STEP_NOT_CANCELLABLE',
						'Started or settled steps require receipts.',
					);
				await lockBudget(db, p, day, policy);
				const q = step.quote_json;
				await db.query(
					`UPDATE ${steps(db)} SET status='cancelled' WHERE tenant_id=$1 AND breaker_id=$2 AND step_id=$3`,
					[p.tenantId, id, stepId],
				);
				const budget = await db.query(
					`UPDATE ${budgets(db)} SET reserved_micros=reserved_micros-$3,reserved_tokens=reserved_tokens-$4 WHERE tenant_id=$1 AND budget_day=$2::date
			 AND reserved_micros>=$3 AND reserved_tokens>=$4 RETURNING tenant_id`,
					[p.tenantId, day, q.maxSpendMicros, q.maxTokens],
				);
				if (budget.rowCount !== 1) throw new Error('Tenant reservation disappeared.');
				const updated = await db.query<ExecutionRow>(
					`UPDATE ${executions(db)} SET reserved_micros=reserved_micros-$3,reserved_tokens=reserved_tokens-$4,audit_checksum=$5,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 AND reserved_micros>=$3 AND reserved_tokens>=$4 RETURNING *`,
					[
						p.tenantId,
						id,
						q.maxSpendMicros,
						q.maxTokens,
						checksum({
							previous: row.audit_checksum,
							admissionId,
							cancelled: true,
							version: row.version + 1,
						}),
					],
				);
				if (!updated.rows[0]) throw new Error('Execution reservation disappeared.');
				await record(db, p, updated.rows[0], 'runaway_unstarted_step_cancelled');
				return dto(updated.rows[0]);
			},
		);
	}
	async checkDeadline(p: Principal, id: string, idempotencyKey: string) {
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.access(p, visible.payload_json.executionId, 'check_deadline');
		const policy = await this.policy(p, visible.payload_json.executionId, dayNow());
		return await this.coordinator.execute(
			{ ...p, operation: 'f44.deadline', idempotencyKey, request: { id } },
			async (db) => {
				const row = await find(db, p, id, true);
				if (!row) throw new Error('Runtime breaker disappeared.');
				const now = await clockMs(db);
				return dto(
					now >= effective(row, policy).deadline
						? await trip(db, p, row, 'wall_clock_ceiling', now)
						: row,
				);
			},
		);
	}
	async observeHalt(p: Principal, id: string, receiptId: string, idempotencyKey: string) {
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.access(p, visible.payload_json.executionId, 'observe_halt');
		if (!visible.trip_id || visible.tripped_at_ms === null)
			throw new RunawayBreakerError(409, 'BREAKER_NOT_TRIPPED', 'No suspension requested.');
		const receipt = await this.receipts.readHalt(
			p,
			visible.payload_json.executionId,
			visible.trip_id,
			receiptId,
		);
		if (!receipt || receipt.receiptId !== receiptId)
			throw new RunawayBreakerError(
				404,
				'BREAKER_HALT_RECEIPT_MISSING',
				'Actual runtime halt receipt unavailable.',
			);
		const observed = verifyHaltReceipt(
			p.tenantId,
			visible.payload_json.executionId,
			visible.trip_id,
			Number(visible.tripped_at_ms),
			receipt,
			Date.now(),
		);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f44.observe-halt',
				idempotencyKey,
				request: { id, receiptDigest: checksum(observed) },
			},
			async (db) => {
				const row = await find(db, p, id, true);
				if (!row || row.status !== 'suspend_requested' || row.trip_id !== visible.trip_id)
					throw new RunawayBreakerError(409, 'BREAKER_HALT_CHANGED', 'Suspension state changed.');
				const updated = await db.query<ExecutionRow>(
					`UPDATE ${executions(db)} SET status='suspended',halt_receipt_json=$3::jsonb,audit_checksum=$4,version=version+1,updated_at=clock_timestamp()
			 WHERE tenant_id=$1 AND id=$2 RETURNING *`,
					[
						p.tenantId,
						id,
						canonicalNrj8nJson(observed),
						checksum({ previous: row.audit_checksum, observed, version: row.version + 1 }),
					],
				);
				if (!updated.rows[0]) throw new Error('Halt receipt update failed.');
				await record(db, p, updated.rows[0], 'runaway_halt_observed');
				return dto(updated.rows[0]);
			},
		);
	}
}
export {
	evaluateAdmission,
	verifyStepQuote,
	verifyStepReceipt,
	verifyHaltReceipt,
	formatRunawaySseFrame,
};
export type { BreakerLimits, StepQuote, StepReceipt, HaltReceipt };
