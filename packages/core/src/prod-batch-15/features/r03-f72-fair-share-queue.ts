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
	selectDeficitRoundRobin,
	validatePoolPolicy,
	queueHasCapacity,
	type PoolPolicy,
	type TenantFairPolicy,
	type FairCandidate,
} from './r03-f72-drr-scheduler';

export const FAIR_SHARE_QUEUE_EVENT_TYPE =
	'com.kestrel.r03.real_time_backpressure_tenant_fair_share_queueing.v1';
const identifier = z.string().regex(/^[a-zA-Z0-9_.:/-]{1,128}$/);
const lane = z.enum(['interactive', 'batch']);
export const CreateFairShareQueueSchema = z
	.object({ jobId: identifier, executionId: identifier, requestedLane: lane })
	.strict();
export const UpdateFairShareQueueSchema = z.object({ action: z.literal('cancel_queued') }).strict();
export type CreateFairShareQueueInput = z.infer<typeof CreateFairShareQueueSchema>;
export type UpdateFairShareQueueInput = z.infer<typeof UpdateFairShareQueueSchema>;
type Principal = { tenantId: string; actorId: string };
type JobStatus = 'queued' | 'leased' | 'started' | 'completed' | 'failed' | 'cancelled';
type TenantAction = 'enqueue' | 'read' | 'cancel';
export type FairShareAuthorizer = (
	p: Principal,
	jobId: string,
	executionId: string,
	action: TenantAction,
) => Promise<boolean>;
export interface FairJobBinding {
	tenantId: string;
	jobId: string;
	executionId: string;
	workRef: string;
	costUnits: number;
	pool: PoolPolicy;
	tenant: TenantFairPolicy;
}
export interface FairWorkerBinding {
	workerId: string;
	poolId: string;
	lane: PoolPolicy['lane'];
	dedicatedTenantId: string | null;
	policyRevision: number;
}
export type FairJobProvider = (
	p: Principal,
	jobId: string,
	executionId: string,
	requestedLane: PoolPolicy['lane'],
) => Promise<FairJobBinding | null>;
export type FairWorkerProvider = (
	p: Principal,
	poolId: string,
) => Promise<FairWorkerBinding | null>;
export interface StartGateReceipt {
	tenantId: string;
	jobId: string;
	executionId: string;
	poolId: string;
	leaseId: string;
	approved: true;
	permitDigest: string;
	expiresAtMs: number;
}
export type FairStartGate = (p: Principal, job: FairWorkerJob) => Promise<StartGateReceipt | null>;
export interface FairCompletionReceipt {
	tenantId: string;
	jobId: string;
	executionId: string;
	poolId: string;
	leaseId: string;
	receiptId: string;
	outcome: 'completed' | 'failed';
	finishedAtMs: number;
}
export type FairReceiptProvider = (
	p: Principal,
	job: FairWorkerJob,
	receiptId: string,
) => Promise<FairCompletionReceipt | null>;
export interface FairWorkerJob {
	tenantId: string;
	jobId: string;
	executionId: string;
	poolId: string;
	workRef: string;
	leaseId: string;
	leaseUntilMs: number;
}
interface PoolRow extends Record<string, unknown> {
	pool_id: string;
	policy_json: PoolPolicy;
	queued_count: number;
	inflight_count: number;
	cursor_tenant: string | null;
	cursor_burst: number;
}
interface TenantRow extends Record<string, unknown> {
	tenant_id: string;
	policy_json: TenantFairPolicy;
	queued_count: number;
	inflight_count: number;
	deficit: number;
}
interface CandidateRow extends TenantRow {
	head_cost: number | null;
	head_id: string | null;
}
interface JobRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	job_id: string;
	execution_id: string;
	work_ref: string;
	pool_id: string;
	cost_units: number;
	status: JobStatus;
	enqueued_at_ms: string | number;
	started_at_ms: string | number | null;
	completed_at_ms: string | number | null;
	lease_id: string | null;
	lease_until_ms: string | number | null;
	attempts: number;
}
interface LeaseRow extends Record<string, unknown> {
	lease_id: string;
	job_id: string;
	worker_id: string;
	worker_tenant_id: string;
	worker_actor_id: string;
	status: string;
	expires_at_ms: string | number;
}
export class FairShareQueueError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'FairShareQueueError';
	}
}
const pools = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_fair_pools_f72');
const tenants = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_fair_tenants_f72');
const jobs = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_fair_share_queue_f72');
const leases = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_fair_leases_f72');
const checksum = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const hex = (v: string) => /^[a-f0-9]{64}$/.test(v);
async function clock(db: SqlQueryExecutor) {
	const r = await db.query<{ now_ms: string | number }>(
		'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms',
	);
	const now = Number(r.rows[0]?.now_ms);
	if (!Number.isSafeInteger(now) || now < 1)
		throw new Error('Scheduler database clock unavailable.');
	return now;
}
function publicJob(r: JobRow) {
	return {
		id: r.id,
		jobId: r.job_id,
		executionId: r.execution_id,
		status: r.status,
		enqueuedAtMs: Number(r.enqueued_at_ms),
		startedAtMs: r.started_at_ms === null ? null : Number(r.started_at_ms),
		completedAtMs: r.completed_at_ms === null ? null : Number(r.completed_at_ms),
		attempts: r.attempts,
	};
}
function workerJob(r: JobRow): FairWorkerJob {
	if (!r.lease_id || r.lease_until_ms === null) throw new Error('Missing job lease.');
	return {
		tenantId: r.tenant_id,
		jobId: r.job_id,
		executionId: r.execution_id,
		poolId: r.pool_id,
		workRef: r.work_ref,
		leaseId: r.lease_id,
		leaseUntilMs: Number(r.lease_until_ms),
	};
}
async function poolLock(db: SqlQueryExecutor, poolId: string) {
	const r = await db.query<PoolRow>(`SELECT * FROM ${pools(db)} WHERE pool_id=$1 FOR UPDATE`, [
		poolId,
	]);
	if (!r.rows[0]) throw new Error('Scheduler pool missing.');
	return r.rows[0];
}
async function findTenantJob(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const r = await db.query<JobRow>(
		`SELECT * FROM ${jobs(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	return r.rows[0] ?? null;
}
async function findWorkerJob(db: SqlQueryExecutor, poolId: string, leaseId: string, lock = false) {
	const r = await db.query<JobRow>(
		`SELECT * FROM ${jobs(db)} WHERE pool_id=$1 AND lease_id=$2${lock ? ' FOR UPDATE' : ''}`,
		[poolId, leaseId],
	);
	return r.rows[0] ?? null;
}
async function record(db: SqlQueryExecutor, actorId: string, row: JobRow, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		tenantId: row.tenant_id,
		actorId,
		featureId: 'R03-F72',
		entityId: row.id,
		action,
		latencyMs: 0,
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: row.tenant_id,
		eventKey: 'f72:' + row.id + ':' + row.attempts + ':' + action,
		topic: FAIR_SHARE_QUEUE_EVENT_TYPE,
		payload: {
			queueId: row.id,
			jobId: row.job_id,
			executionId: row.execution_id,
			status: row.status,
			attempt: row.attempts,
			action,
		},
	});
}
async function changeCounts(
	db: SqlQueryExecutor,
	poolId: string,
	tenantId: string,
	queued: number,
	inflight: number,
) {
	const a = await db.query(
		`UPDATE ${pools(db)} SET queued_count=queued_count+$2,inflight_count=inflight_count+$3
	 WHERE pool_id=$1 AND queued_count+$2>=0 AND inflight_count+$3>=0 RETURNING pool_id`,
		[poolId, queued, inflight],
	);
	const b = await db.query(
		`UPDATE ${tenants(db)} SET queued_count=queued_count+$3,inflight_count=inflight_count+$4
	 WHERE pool_id=$1 AND tenant_id=$2 AND queued_count+$3>=0 AND inflight_count+$4>=0 RETURNING tenant_id`,
		[poolId, tenantId, queued, inflight],
	);
	if (a.rowCount !== 1 || b.rowCount !== 1) throw new Error('Queue counter inconsistency.');
}

/** Durable weighted deficit scheduler. Interactive/batch and dedicated
 * lanes come from trusted entitlement, not caller claims. Job payloads stay
 * in the canonical execution store; only opaque work references are queued. */
export class FairShareQueueService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: FairShareAuthorizer,
		private readonly resolveJob: FairJobProvider,
		private readonly resolveWorker: FairWorkerProvider,
		private readonly startGate: FairStartGate,
		private readonly readReceipt: FairReceiptProvider,
	) {}
	private async access(p: Principal, jobId: string, executionId: string, action: TenantAction) {
		if (!p.tenantId || !p.actorId || !(await this.authorize(p, jobId, executionId, action)))
			throw new FairShareQueueError(403, 'FAIR_QUEUE_DENIED', 'Queue access denied.');
	}
	private async worker(p: Principal, poolId: string) {
		const binding = await this.resolveWorker(p, poolId);
		if (
			!binding ||
			binding.poolId !== poolId ||
			!binding.workerId ||
			!Number.isSafeInteger(binding.policyRevision)
		)
			throw new FairShareQueueError(403, 'FAIR_WORKER_DENIED', 'Worker pool assignment denied.');
		return binding;
	}
	private async syncPool(db: SqlQueryExecutor, pool: PoolPolicy) {
		await db.query(
			`INSERT INTO ${pools(db)}(pool_id,policy_json) VALUES($1,$2::jsonb) ON CONFLICT(pool_id) DO NOTHING`,
			[pool.poolId, canonicalNrj8nJson(pool)],
		);
		const current = await poolLock(db, pool.poolId);
		if (
			pool.lane !== current.policy_json.lane ||
			pool.dedicatedTenantId !== current.policy_json.dedicatedTenantId ||
			pool.revision < current.policy_json.revision ||
			(pool.revision === current.policy_json.revision &&
				checksum(pool) !== checksum(current.policy_json))
		)
			throw new FairShareQueueError(
				409,
				'FAIR_POOL_POLICY_CHANGED',
				'Pool identity or policy revision inconsistent.',
			);
		if (pool.revision > current.policy_json.revision)
			await db.query(`UPDATE ${pools(db)} SET policy_json=$2::jsonb WHERE pool_id=$1`, [
				pool.poolId,
				canonicalNrj8nJson(pool),
			]);
		return current;
	}
	async create(p: Principal, idempotencyKey: string, raw: unknown) {
		const input = CreateFairShareQueueSchema.parse(raw);
		await this.access(p, input.jobId, input.executionId, 'enqueue');
		const approved = await this.resolveJob(p, input.jobId, input.executionId, input.requestedLane);
		if (
			!approved ||
			approved.tenantId !== p.tenantId ||
			approved.jobId !== input.jobId ||
			approved.executionId !== input.executionId ||
			approved.tenant.tenantId !== p.tenantId ||
			!identifier.safeParse(approved.workRef).success ||
			!Number.isSafeInteger(approved.costUnits) ||
			approved.costUnits < 1 ||
			approved.costUnits > 1000
		)
			throw new FairShareQueueError(
				403,
				'FAIR_JOB_BINDING_REQUIRED',
				'Authorized job and pool binding required.',
			);
		validatePoolPolicy(approved.pool, approved.tenant);
		const poolPolicy: PoolPolicy = {
			poolId: approved.pool.poolId,
			lane: approved.pool.lane,
			dedicatedTenantId: approved.pool.dedicatedTenantId,
			revision: approved.pool.revision,
			maxQueued: approved.pool.maxQueued,
			maxInFlight: approved.pool.maxInFlight,
			maxTenants: approved.pool.maxTenants,
			quantumUnits: approved.pool.quantumUnits,
		};
		const tenantPolicy: TenantFairPolicy = {
			tenantId: approved.tenant.tenantId,
			revision: approved.tenant.revision,
			weight: approved.tenant.weight,
			maxQueued: approved.tenant.maxQueued,
			maxInFlight: approved.tenant.maxInFlight,
		};
		const binding = {
			pool: poolPolicy,
			tenant: tenantPolicy,
			workRef: approved.workRef,
			costUnits: approved.costUnits,
		};
		return await this.coordinator.execute(
			{ ...p, operation: 'f72.enqueue', idempotencyKey, request: { ...input } },
			async (db) => {
				const pool = await this.syncPool(db, binding.pool);
				const existing = await db.query<TenantRow>(
					`SELECT * FROM ${tenants(db)} WHERE pool_id=$1 AND tenant_id=$2 FOR UPDATE`,
					[binding.pool.poolId, p.tenantId],
				);
				if (!existing.rows[0]) {
					const count = await db.query<{ count: string }>(
						`SELECT count(*)::text AS count FROM ${tenants(db)} WHERE pool_id=$1`,
						[binding.pool.poolId],
					);
					if (Number(count.rows[0]?.count) >= binding.pool.maxTenants)
						throw new FairShareQueueError(
							429,
							'FAIR_POOL_TENANT_LIMIT',
							'Pool tenant limit reached.',
						);
					await db.query(
						`INSERT INTO ${tenants(db)}(pool_id,tenant_id,policy_json) VALUES($1,$2,$3::jsonb)`,
						[binding.pool.poolId, p.tenantId, canonicalNrj8nJson(binding.tenant)],
					);
				} else {
					const old = existing.rows[0].policy_json;
					if (
						binding.tenant.revision < old.revision ||
						(binding.tenant.revision === old.revision && checksum(binding.tenant) !== checksum(old))
					)
						throw new FairShareQueueError(
							409,
							'FAIR_TENANT_POLICY_CHANGED',
							'Tenant queue policy inconsistent.',
						);
					if (binding.tenant.revision > old.revision)
						await db.query(
							`UPDATE ${tenants(db)} SET policy_json=$3::jsonb WHERE pool_id=$1 AND tenant_id=$2`,
							[binding.pool.poolId, p.tenantId, canonicalNrj8nJson(binding.tenant)],
						);
				}
				if (
					!queueHasCapacity(
						pool.queued_count,
						existing.rows[0]?.queued_count ?? 0,
						binding.pool,
						binding.tenant,
					)
				)
					throw new FairShareQueueError(
						429,
						'FAIR_QUEUE_BACKPRESSURE',
						'Tenant or pool queue is full.',
					);
				const id = randomUUID(),
					now = await clock(db);
				const result = await db.query<JobRow>(
					`INSERT INTO ${jobs(db)}(id,tenant_id,job_id,execution_id,work_ref,pool_id,cost_units,status,enqueued_at_ms)
			 VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8) ON CONFLICT(tenant_id,job_id) DO NOTHING RETURNING *`,
					[
						id,
						p.tenantId,
						input.jobId,
						input.executionId,
						binding.workRef,
						binding.pool.poolId,
						binding.costUnits,
						now,
					],
				);
				if (!result.rows[0])
					throw new FairShareQueueError(409, 'FAIR_JOB_EXISTS', 'Job already queued or processed.');
				await changeCounts(db, binding.pool.poolId, p.tenantId, 1, 0);
				await record(db, p.actorId, result.rows[0], 'fair_job_enqueued');
				return publicJob(result.rows[0]);
			},
		);
	}
	async getById(p: Principal, id: string) {
		const row = await findTenantJob(this.db, p, id);
		if (!row) return null;
		await this.access(p, row.job_id, row.execution_id, 'read');
		return publicJob(row);
	}
	async claim(p: Principal, poolId: string, idempotencyKey: string) {
		const worker = await this.worker(p, poolId);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f72.claim',
				idempotencyKey,
				request: { poolId, workerId: worker.workerId },
			},
			async (db) => {
				const pool = await poolLock(db, poolId),
					policy = pool.policy_json;
				if (
					worker.lane !== policy.lane ||
					worker.dedicatedTenantId !== policy.dedicatedTenantId ||
					worker.policyRevision !== policy.revision
				)
					throw new FairShareQueueError(
						403,
						'FAIR_WORKER_POOL_MISMATCH',
						'Worker not assigned to current pool/lane.',
					);
				const now = await clock(db);
				// Reclaim only leases never marked started. Ambiguous started jobs
				// retain capacity until actual completion/reconciliation evidence.
				const expired = await db.query<JobRow>(
					`SELECT * FROM ${jobs(db)} WHERE pool_id=$1 AND status='leased' AND lease_until_ms<=$2 ORDER BY lease_until_ms LIMIT 100 FOR UPDATE`,
					[poolId, now],
				);
				for (const row of expired.rows) {
					await db.query(
						`UPDATE ${leases(db)} SET status='expired' WHERE lease_id=$1 AND status='leased'`,
						[row.lease_id],
					);
					const requeued = await db.query<JobRow>(
						`UPDATE ${jobs(db)} SET status='queued',lease_id=NULL,lease_until_ms=NULL WHERE id=$1 AND status='leased' RETURNING *`,
						[row.id],
					);
					if (!requeued.rows[0]) throw new Error('Expired lease requeue conflict.');
					await changeCounts(db, poolId, row.tenant_id, 1, -1);
					await record(db, p.actorId, requeued.rows[0], 'fair_lease_expired');
					pool.inflight_count--;
					pool.queued_count++;
				}
				if (pool.inflight_count >= policy.maxInFlight)
					return { job: null, reason: 'pool_capacity' };
				const candidates = await db.query<CandidateRow>(
					`SELECT t.*,h.cost_units AS head_cost,h.id AS head_id FROM ${tenants(db)} t
			 LEFT JOIN LATERAL(SELECT j.id,j.cost_units FROM ${jobs(db)} j WHERE j.pool_id=t.pool_id AND j.tenant_id=t.tenant_id AND j.status='queued' ORDER BY j.queue_order LIMIT 1)h ON true
			 WHERE t.pool_id=$1 ORDER BY t.tenant_id`,
					[poolId],
				);
				const observed: FairCandidate[] = candidates.rows.map((r) => ({
					tenantId: r.tenant_id,
					weight: r.policy_json.weight,
					deficit: r.deficit,
					queued: r.queued_count,
					inFlight: r.inflight_count,
					maxInFlight: r.policy_json.maxInFlight,
					headCost: r.head_cost,
				}));
				const selected = selectDeficitRoundRobin(
					observed,
					{ tenantId: pool.cursor_tenant, burst: pool.cursor_burst },
					policy.quantumUnits,
				);
				if (selected.deficits.length) {
					const credits = selected.deficits.map((c) => ({
						tenant_id: c.tenantId,
						deficit: c.deficit,
					}));
					await db.query(
						`UPDATE ${tenants(db)} t SET deficit=c.deficit FROM jsonb_to_recordset($2::jsonb) AS c(tenant_id text,deficit integer)
				 WHERE t.pool_id=$1 AND t.tenant_id=c.tenant_id`,
						[poolId, canonicalNrj8nJson(credits)],
					);
				}
				await db.query(
					`UPDATE ${pools(db)} SET cursor_tenant=$2,cursor_burst=$3 WHERE pool_id=$1`,
					[poolId, selected.cursor.tenantId, selected.cursor.burst],
				);
				if (!selected.tenantId) return { job: null, reason: 'no_eligible_job' };
				if (policy.dedicatedTenantId !== null && selected.tenantId !== policy.dedicatedTenantId)
					throw new Error('Dedicated pool isolation conflict.');
				const chosen = candidates.rows.find((r) => r.tenant_id === selected.tenantId);
				if (!chosen?.head_id) throw new Error('Selected queue head missing.');
				const leaseId = randomUUID(),
					expires = now + 30000;
				const updated = await db.query<JobRow>(
					`UPDATE ${jobs(db)} SET status='leased',lease_id=$3,lease_until_ms=$4,attempts=attempts+1
			 WHERE pool_id=$1 AND id=$2 AND status='queued' RETURNING *`,
					[poolId, chosen.head_id, leaseId, expires],
				);
				if (!updated.rows[0]) throw new Error('Queue claim conflict.');
				const row = updated.rows[0];
				await db.query(
					`INSERT INTO ${leases(db)}(lease_id,job_id,worker_id,worker_tenant_id,worker_actor_id,status,expires_at_ms)
			 VALUES($1,$2,$3,$4,$5,'leased',$6)`,
					[leaseId, row.id, worker.workerId, p.tenantId, p.actorId, expires],
				);
				await changeCounts(db, poolId, row.tenant_id, -1, 1);
				await record(db, p.actorId, row, 'fair_job_leased');
				return { job: { ...workerJob(row) }, reason: null };
			},
		);
	}
	private async requireWorkerLease(
		db: SqlQueryExecutor,
		p: Principal,
		worker: FairWorkerBinding,
		leaseId: string,
	) {
		const lease = await db.query<LeaseRow>(
			`SELECT * FROM ${leases(db)} WHERE lease_id=$1 AND worker_id=$2 AND worker_tenant_id=$3 AND worker_actor_id=$4`,
			[leaseId, worker.workerId, p.tenantId, p.actorId],
		);
		if (!lease.rows[0])
			throw new FairShareQueueError(403, 'FAIR_LEASE_DENIED', 'Worker lease not owned by actor.');
		return lease.rows[0];
	}
	async start(p: Principal, poolId: string, leaseId: string, idempotencyKey: string) {
		const worker = await this.worker(p, poolId),
			visible = await findWorkerJob(this.db, poolId, leaseId);
		if (!visible) return null;
		await this.requireWorkerLease(this.db, p, worker, leaseId);
		const job = workerJob(visible),
			gate = await this.startGate(p, job);
		if (
			!gate ||
			!Object.is(gate.approved, true) ||
			gate.tenantId !== job.tenantId ||
			gate.jobId !== job.jobId ||
			gate.executionId !== job.executionId ||
			gate.poolId !== poolId ||
			gate.leaseId !== leaseId ||
			!hex(gate.permitDigest) ||
			!Number.isSafeInteger(gate.expiresAtMs) ||
			gate.expiresAtMs <= Date.now()
		) {
			throw new FairShareQueueError(
				403,
				'FAIR_ADMISSION_GATE_REQUIRED',
				'Current execution/budget/admission permit required.',
			);
		}
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f72.start',
				idempotencyKey,
				request: { poolId, leaseId, permitDigest: gate.permitDigest },
			},
			async (db) => {
				const pool = await poolLock(db, poolId);
				if (
					worker.lane !== pool.policy_json.lane ||
					worker.dedicatedTenantId !== pool.policy_json.dedicatedTenantId ||
					worker.policyRevision !== pool.policy_json.revision
				)
					throw new FairShareQueueError(403, 'FAIR_WORKER_POOL_MISMATCH', 'Pool policy changed.');
				const row = await findWorkerJob(db, poolId, leaseId, true),
					lease = await this.requireWorkerLease(db, p, worker, leaseId),
					now = await clock(db);
				if (
					!row ||
					row.status !== 'leased' ||
					lease.status !== 'leased' ||
					Number(lease.expires_at_ms) <= now ||
					gate.expiresAtMs <= now ||
					now < Number(row.enqueued_at_ms)
				)
					throw new FairShareQueueError(
						409,
						'FAIR_LEASE_EXPIRED',
						'Job lease or admission gate expired.',
					);
				await db.query(
					`UPDATE ${leases(db)} SET status='started',started_at_ms=$2,permit_digest=$3 WHERE lease_id=$1 AND status='leased'`,
					[leaseId, now, gate.permitDigest],
				);
				const changed = await db.query<JobRow>(
					`UPDATE ${jobs(db)} SET status='started',started_at_ms=$2 WHERE id=$1 AND status='leased' RETURNING *`,
					[row.id, now],
				);
				if (!changed.rows[0]) throw new Error('Job start conflict.');
				await record(db, p.actorId, changed.rows[0], 'fair_job_started');
				return {
					job: { ...workerJob(changed.rows[0]) },
					permitDigest: gate.permitDigest,
					queueWaitMs: now - Number(row.enqueued_at_ms),
				};
			},
		);
	}
	async complete(
		p: Principal,
		poolId: string,
		leaseId: string,
		receiptId: string,
		idempotencyKey: string,
	) {
		const worker = await this.worker(p, poolId),
			visible = await findWorkerJob(this.db, poolId, leaseId);
		if (!visible) return null;
		await this.requireWorkerLease(this.db, p, worker, leaseId);
		const job = workerJob(visible),
			receipt = await this.readReceipt(p, job, receiptId);
		if (
			!receipt ||
			receipt.receiptId !== receiptId ||
			!identifier.safeParse(receipt.receiptId).success ||
			receipt.tenantId !== job.tenantId ||
			receipt.jobId !== job.jobId ||
			receipt.executionId !== job.executionId ||
			receipt.poolId !== poolId ||
			receipt.leaseId !== leaseId ||
			!['completed', 'failed'].includes(receipt.outcome) ||
			visible.started_at_ms === null ||
			!Number.isSafeInteger(receipt.finishedAtMs) ||
			receipt.finishedAtMs < Number(visible.started_at_ms) ||
			receipt.finishedAtMs > Date.now()
		) {
			throw new FairShareQueueError(
				404,
				'FAIR_RECEIPT_INVALID',
				'Trusted completion receipt unavailable or mismatched.',
			);
		}
		const observed = {
				receiptId: receipt.receiptId,
				outcome: receipt.outcome,
				finishedAtMs: receipt.finishedAtMs,
			},
			receiptDigest = checksum(observed);
		return await this.coordinator.execute(
			{
				...p,
				operation: 'f72.complete',
				idempotencyKey,
				request: { poolId, leaseId, receiptDigest },
			},
			async (db) => {
				await poolLock(db, poolId);
				const row = await findWorkerJob(db, poolId, leaseId, true),
					lease = await this.requireWorkerLease(db, p, worker, leaseId);
				if (!row || row.status !== 'started' || lease.status !== 'started')
					throw new FairShareQueueError(
						409,
						'FAIR_COMPLETION_CONFLICT',
						'Job already completed or changed.',
					);
				await db.query(
					`UPDATE ${leases(db)} SET status=$2,receipt_json=$3::jsonb,receipt_digest=$4 WHERE lease_id=$1 AND status='started'`,
					[leaseId, observed.outcome, canonicalNrj8nJson(observed), receiptDigest],
				);
				const changed = await db.query<JobRow>(
					`UPDATE ${jobs(db)} SET status=$2,completed_at_ms=$3 WHERE id=$1 AND status='started' RETURNING *`,
					[row.id, observed.outcome, observed.finishedAtMs],
				);
				if (!changed.rows[0]) throw new Error('Job completion conflict.');
				await changeCounts(db, poolId, row.tenant_id, 0, -1);
				await record(db, p.actorId, changed.rows[0], 'fair_job_' + observed.outcome);
				return publicJob(changed.rows[0]);
			},
		);
	}
	async update(p: Principal, id: string, idempotencyKey: string, raw: unknown) {
		UpdateFairShareQueueSchema.parse(raw);
		const visible = await findTenantJob(this.db, p, id);
		if (!visible) return null;
		await this.access(p, visible.job_id, visible.execution_id, 'cancel');
		return await this.coordinator.execute(
			{ ...p, operation: 'f72.cancel', idempotencyKey, request: { id } },
			async (db) => {
				await poolLock(db, visible.pool_id);
				const row = await findTenantJob(db, p, id, true);
				if (!row || row.status !== 'queued')
					throw new FairShareQueueError(
						409,
						'FAIR_JOB_NOT_CANCELLABLE',
						'Leased or started job cannot be cancelled here.',
					);
				const changed = await db.query<JobRow>(
					`UPDATE ${jobs(db)} SET status='cancelled' WHERE tenant_id=$1 AND id=$2 AND status='queued' RETURNING *`,
					[p.tenantId, id],
				);
				if (!changed.rows[0]) throw new Error('Job cancellation conflict.');
				await changeCounts(db, row.pool_id, p.tenantId, -1, 0);
				await record(db, p.actorId, changed.rows[0], 'fair_job_cancelled');
				return publicJob(changed.rows[0]);
			},
		);
	}
	async delete(p: Principal, id: string, idempotencyKey: string) {
		return await this.update(p, id, idempotencyKey, { action: 'cancel_queued' });
	}
	async observedQueueStats(p: Principal, id: string) {
		const visible = await findTenantJob(this.db, p, id);
		if (!visible) return null;
		await this.access(p, visible.job_id, visible.execution_id, 'read');
		const counts = await this.db.query<{ queued_count: number; inflight_count: number }>(
			`SELECT queued_count,inflight_count FROM ${tenants(this.db)} WHERE pool_id=$1 AND tenant_id=$2`,
			[visible.pool_id, p.tenantId],
		);
		const metrics = await this.db.query<{ sample_count: string; p99_ms: number | string | null }>(
			`SELECT count(*)::text AS sample_count,percentile_cont(0.99) WITHIN GROUP(ORDER BY wait_ms) AS p99_ms
		 FROM(SELECT (started_at_ms-enqueued_at_ms)::double precision AS wait_ms FROM ${jobs(this.db)} WHERE pool_id=$1 AND tenant_id=$2 AND started_at_ms IS NOT NULL
		 ORDER BY started_at_ms DESC LIMIT 10000) samples`,
			[visible.pool_id, p.tenantId],
		);
		return {
			queued: counts.rows[0]?.queued_count ?? 0,
			inFlight: counts.rows[0]?.inflight_count ?? 0,
			sampleCount: Number(metrics.rows[0]?.sample_count ?? 0),
			p99QueueWaitMs:
				metrics.rows[0]?.p99_ms === null || metrics.rows[0]?.p99_ms === undefined
					? null
					: Number(metrics.rows[0].p99_ms),
		};
	}
}
export { selectDeficitRoundRobin, validatePoolPolicy, queueHasCapacity };
export type { PoolPolicy, TenantFairPolicy, FairCandidate };
