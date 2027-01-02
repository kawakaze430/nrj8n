import { randomUUID, createHash, randomInt } from 'node:crypto';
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
	priorityRank,
	quotaIdentity,
	validateQuotaPolicy,
	decideQuotaAdmission,
	retryAfterCooldown,
	verifyGovernorReceipt,
	effectivePriority,
	type GlobalQuotaPolicy,
	type GovernorReceipt,
	type UpstreamTarget,
} from './r03-f58-governor-policy';

export const RATE_GOVERNOR_EVENT_TYPE =
	'com.kestrel.r03.distributed_rate_limit_concurrency_governor.v1';
const id = z.string().regex(/^[a-zA-Z0-9_.:/-]{1,128}$/);
const target = z.enum(['stripe', 'salesforce', 'gmail', 'openai', 'custom']);
export const CreateRateGovernorSchema = z
	.object({
		upstreamTarget: target,
		credentialRef: id,
		requestId: id,
		priority: z.enum(['critical', 'high', 'normal', 'low']).default('normal'),
	})
	.strict();
export const UpdateRateGovernorSchema = z.object({ action: z.literal('cancel') }).strict();
export type CreateRateGovernorInput = z.infer<typeof CreateRateGovernorSchema>;
export type UpdateRateGovernorInput = z.infer<typeof UpdateRateGovernorSchema>;
type Principal = { tenantId: string; actorId: string };
type Action = 'enqueue' | 'read' | 'admit' | 'complete' | 'cancel';
type Status = 'queued' | 'started' | 'completed' | 'cancelled';
export type GovernorAuthorizer = (
	p: Principal,
	credentialRef: string,
	target: UpstreamTarget,
	action: Action,
) => Promise<boolean>;
export interface QuotaBinding {
	tenantId: string;
	credentialRef: string;
	policy: GlobalQuotaPolicy;
	highestPriorityRank: number;
}
export type QuotaBindingProvider = (
	p: Principal,
	credentialRef: string,
	target: UpstreamTarget,
) => Promise<QuotaBinding | null>;
export type GovernorReceiptProvider = (
	p: Principal,
	requestId: string,
	permitId: string,
	receiptId: string,
) => Promise<GovernorReceipt | null>;
interface GroupRow extends Record<string, unknown> {
	group_key: string;
	policy_revision: number;
	policy_json: Omit<GlobalQuotaPolicy, 'quotaGroupId'>;
	last_observed_ms: string | number;
	cooldown_until_ms: string | number;
	manual_hold: boolean;
	consecutive_429: number;
	observed_429_count: string | number;
}
interface RequestRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	actor_id: string;
	request_id: string;
	credential_ref: string;
	group_key: string;
	upstream_target: UpstreamTarget;
	status: Status;
	priority_rank: number;
	enqueued_at_ms: string | number;
	admitted_at_ms: string | number | null;
	start_by_ms: string | number | null;
	permit_id: string | null;
	permit_actor_id: string | null;
	consumed_at_ms: string | number | null;
	receipt_json: ReturnType<typeof verifyGovernorReceipt> | null;
	receipt_digest: string | null;
}
export class RateGovernorError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'RateGovernorError';
	}
}
const groups = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_upstream_quota_groups_f58');
const requests = (db: SqlQueryExecutor) =>
	qualifyNrj8nTable(db, 'nrj8n_distributed_rate_governor_f58');
const runtimeMode = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_f58_runtime_mode');
const checksum = (x: unknown) => createHash('sha256').update(canonicalNrj8nJson(x)).digest('hex');

async function requirePostgresQuotaMode(db: SqlQueryExecutor) {
	const row = (
		await db.query<{ mode: string }>(
			`SELECT mode FROM ${runtimeMode(db)} WHERE singleton=1 FOR SHARE`,
		)
	).rows[0];
	if (row?.mode !== 'postgres')
		throw new RateGovernorError(
			503,
			'GOVERNOR_MODE_CONFLICT',
			'Native Redis is the active quota authority.',
		);
}
/** Must run in a caller-owned PostgreSQL transaction. One-way latch avoids
 * mixed independent admission state and dropping active cooldown evidence. */
export async function activateRedisQuotaMode(db: SqlQueryExecutor, marker: string) {
	if (!/^[a-f0-9]{64}$/.test(marker))
		throw new RateGovernorError(400, 'GOVERNOR_MODE_INVALID', 'Invalid Redis authority marker.');
	const mode = runtimeMode(db),
		row = (
			await db.query<{ mode: string; redis_marker: string | null }>(
				`SELECT mode,redis_marker FROM ${mode} WHERE singleton=1 FOR UPDATE`,
			)
		).rows[0];
	if (!row)
		throw new RateGovernorError(503, 'GOVERNOR_MODE_CONFLICT', 'Quota authority unavailable.');
	if (row.mode === 'redis') {
		if (row.redis_marker !== marker)
			throw new RateGovernorError(
				503,
				'GOVERNOR_MODE_CONFLICT',
				'Redis namespace or pepper differs from durable authority.',
			);
		return;
	}
	const active = (
		await db.query<{ blocked: boolean }>(
			`SELECT EXISTS(SELECT 1 FROM ${requests(db)} WHERE status IN('queued','started') OR admitted_at_ms>floor(extract(epoch FROM clock_timestamp())*1000)-1100) OR EXISTS(SELECT 1 FROM ${groups(db)} WHERE manual_hold OR cooldown_until_ms>floor(extract(epoch FROM clock_timestamp())*1000)) AS blocked`,
		)
	).rows[0];
	if (!Object.is(active?.blocked, false))
		throw new RateGovernorError(
			409,
			'GOVERNOR_MODE_ACTIVE',
			'Drain compatibility quota requests and cooldowns before Redis activation.',
		);
	const update = await db.query(
		`UPDATE ${mode} SET mode='redis',redis_marker=$1 WHERE singleton=1 AND mode='postgres' RETURNING singleton`,
		[marker],
	);
	if (update.rowCount !== 1)
		throw new RateGovernorError(409, 'GOVERNOR_MODE_CONFLICT', 'Quota authority changed.');
}
function storedPolicy(policy: GlobalQuotaPolicy) {
	return {
		target: policy.target,
		revision: policy.revision,
		rps: policy.rps,
		maxConcurrency: policy.maxConcurrency,
		maxQueued: policy.maxQueued,
		startSlackMs: policy.startSlackMs,
		agePriorityMs: policy.agePriorityMs,
	};
}
function dto(r: RequestRow) {
	return {
		id: r.id,
		requestId: r.request_id,
		upstreamTarget: r.upstream_target,
		status: r.status,
		enqueuedAtMs: Number(r.enqueued_at_ms),
		receipt: r.receipt_json ? { ...r.receipt_json } : null,
	};
}
async function clockMs(db: SqlQueryExecutor) {
	const r = await db.query<{ now_ms: string | number }>(
		'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms',
	);
	const now = Number(r.rows[0]?.now_ms);
	if (!Number.isSafeInteger(now) || now < 1) throw new Error('Quota database clock unavailable.');
	return now;
}
async function find(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	const r = await db.query<RequestRow>(
		`SELECT * FROM ${requests(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[p.tenantId, id],
	);
	return r.rows[0] ?? null;
}
async function lockGroup(db: SqlQueryExecutor, key: string) {
	const r = await db.query<GroupRow>(`SELECT * FROM ${groups(db)} WHERE group_key=$1 FOR UPDATE`, [
		key,
	]);
	if (!r.rows[0]) throw new Error('Global quota state unavailable.');
	return r.rows[0];
}
async function record(db: SqlQueryExecutor, p: Principal, row: RequestRow, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F58',
		entityId: row.id,
		action,
		latencyMs: 0,
	});
	await new PostgresNrj8nOutbox(db).enqueue({
		tenantId: p.tenantId,
		eventKey: 'f58:' + row.id + ':' + action,
		topic: RATE_GOVERNOR_EVENT_TYPE,
		payload: {
			requestId: row.request_id,
			governorId: row.id,
			target: row.upstream_target,
			status: row.status,
			action,
			httpStatus: row.receipt_json?.httpStatus ?? null,
		},
	});
}

/** Global rolling-window governor, with one DB row lock per canonical
 * credential quota group across all authorized tenants. No raw API key,
 * client-reported worker count, fake 429 metric, or permissive fallback. */
export class RateGovernorService {
	private readonly pepper: Buffer;
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: GovernorAuthorizer,
		private readonly resolveBinding: QuotaBindingProvider,
		private readonly readReceipt: GovernorReceiptProvider,
		pepper: Buffer,
	) {
		if (!Buffer.isBuffer(pepper) || pepper.length !== 32)
			throw new Error('Persistent quota identity pepper required.');
		this.pepper = Buffer.from(pepper);
	}
	private async access(p: Principal, ref: string, target: UpstreamTarget, action: Action) {
		if (!p.tenantId || !p.actorId || !(await this.authorize(p, ref, target, action)))
			throw new RateGovernorError(403, 'GOVERNOR_ACCESS_DENIED', 'Upstream quota access denied.');
	}
	private async binding(p: Principal, ref: string, target: UpstreamTarget) {
		const b = await this.resolveBinding(p, ref, target);
		if (
			!b ||
			b.tenantId !== p.tenantId ||
			b.credentialRef !== ref ||
			b.policy.target !== target ||
			!Number.isSafeInteger(b.highestPriorityRank) ||
			b.highestPriorityRank < 0 ||
			b.highestPriorityRank > 3
		)
			throw new RateGovernorError(
				403,
				'GOVERNOR_BINDING_REQUIRED',
				'Authorized credential quota binding required.',
			);
		validateQuotaPolicy(b.policy);
		return {
			policy: b.policy,
			highestPriorityRank: b.highestPriorityRank,
			key: quotaIdentity(b.policy, this.pepper),
		};
	}
	private async syncPolicy(db: SqlQueryExecutor, key: string, policy: GlobalQuotaPolicy) {
		const group = await lockGroup(db, key),
			metadata = storedPolicy(policy);
		if (
			policy.revision < group.policy_revision ||
			(policy.revision === group.policy_revision &&
				checksum(metadata) !== checksum(group.policy_json))
		) {
			throw new RateGovernorError(
				409,
				'GOVERNOR_POLICY_STALE',
				'Global quota policy revision is stale or inconsistent.',
			);
		}
		if (policy.revision > group.policy_revision) {
			await db.query(
				`UPDATE ${groups(db)} SET policy_revision=$2,policy_json=$3::jsonb WHERE group_key=$1`,
				[key, policy.revision, canonicalNrj8nJson(metadata)],
			);
		}
		return group;
	}
	async create(p: Principal, idempotencyKey: string, raw: unknown) {
		const input = CreateRateGovernorSchema.parse(raw);
		await this.access(p, input.credentialRef, input.upstreamTarget, 'enqueue');
		const binding = await this.binding(p, input.credentialRef, input.upstreamTarget),
			rank = priorityRank(input.priority);
		if (rank < binding.highestPriorityRank)
			throw new RateGovernorError(
				403,
				'GOVERNOR_PRIORITY_DENIED',
				'Priority exceeds authorized level.',
			);
		return await this.coordinator.execute(
			{ ...p, operation: 'f58.enqueue', idempotencyKey, request: { ...input } },
			async (db) => {
				await requirePostgresQuotaMode(db);
				const initialNow = await clockMs(db);
				await db.query(
					`INSERT INTO ${groups(db)}(group_key,policy_revision,policy_json,last_observed_ms,cooldown_until_ms)
			 VALUES($1,$2,$3::jsonb,$4,0) ON CONFLICT(group_key) DO NOTHING`,
					[
						binding.key,
						binding.policy.revision,
						canonicalNrj8nJson(storedPolicy(binding.policy)),
						initialNow,
					],
				);
				const group = await this.syncPolicy(db, binding.key, binding.policy),
					now = await clockMs(db);
				if (now < Number(group.last_observed_ms))
					throw new RateGovernorError(503, 'GOVERNOR_CLOCK_REGRESSION', 'Quota clock regressed.');
				const count = await db.query<{ count: string }>(
					`SELECT count(*)::text AS count FROM ${requests(db)} WHERE group_key=$1 AND status='queued'`,
					[binding.key],
				);
				if (Number(count.rows[0]?.count) >= binding.policy.maxQueued)
					throw new RateGovernorError(429, 'GOVERNOR_QUEUE_FULL', 'Global quota queue is full.');
				const id = randomUUID();
				const result = await db.query<RequestRow>(
					`INSERT INTO ${requests(db)}(id,tenant_id,actor_id,request_id,credential_ref,group_key,upstream_target,status,priority_rank,enqueued_at_ms)
			 VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,$9) ON CONFLICT(tenant_id,request_id) DO NOTHING RETURNING *`,
					[
						id,
						p.tenantId,
						p.actorId,
						input.requestId,
						input.credentialRef,
						binding.key,
						input.upstreamTarget,
						rank,
						now,
					],
				);
				if (!result.rows[0])
					throw new RateGovernorError(
						409,
						'GOVERNOR_REQUEST_EXISTS',
						'Request already queued or processed.',
					);
				await db.query(`UPDATE ${groups(db)} SET last_observed_ms=$2 WHERE group_key=$1`, [
					binding.key,
					now,
				]);
				await record(db, p, result.rows[0], 'governor_enqueued');
				return dto(result.rows[0]);
			},
		);
	}
	async getById(p: Principal, id: string) {
		const row = await find(this.db, p, id);
		if (!row) return null;
		await this.access(p, row.credential_ref, row.upstream_target, 'read');
		return dto(row);
	}
	/** Immediately before an upstream request, acquire one short start permit.
	 * Adapter must start before startByMs, deduplicate permitId, and report
	 * trusted completion. An ambiguous/expired start never frees concurrency. */
	async tryAcquire(p: Principal, id: string, idempotencyKey: string) {
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.access(p, visible.credential_ref, visible.upstream_target, 'admit');
		const binding = await this.binding(p, visible.credential_ref, visible.upstream_target);
		if (binding.key !== visible.group_key)
			throw new RateGovernorError(
				409,
				'GOVERNOR_CREDENTIAL_CHANGED',
				'Credential quota binding changed.',
			);
		return await this.coordinator.execute(
			{ ...p, operation: 'f58.acquire', idempotencyKey, request: { id } },
			async (db) => {
				await requirePostgresQuotaMode(db);
				const group = await this.syncPolicy(db, binding.key, binding.policy),
					row = await find(db, p, id, true);
				if (!row || row.status !== 'queued')
					return {
						allowed: false,
						reason: 'not_queued',
						permitId: null,
						startByMs: null,
						retryAtMs: null,
					};
				if (row.priority_rank < binding.highestPriorityRank)
					throw new RateGovernorError(
						403,
						'GOVERNOR_PRIORITY_DENIED',
						'Queued priority is no longer authorized; cancel and requeue.',
					);
				const now = await clockMs(db);
				const head = await db.query<{ id: string }>(
					`SELECT id FROM ${requests(db)} WHERE group_key=$1 AND status='queued'
			 ORDER BY GREATEST(0,priority_rank-floor(GREATEST(0,$2-enqueued_at_ms)/$3::numeric)),queue_order LIMIT 1`,
					[binding.key, now, binding.policy.agePriorityMs],
				);
				const recent = await db.query<{ count: string; oldest: string | null }>(
					`SELECT count(*)::text AS count,min(admitted_at_ms)::text AS oldest
			 FROM ${requests(db)} WHERE group_key=$1 AND admitted_at_ms>$2`,
					[binding.key, now - 1100],
				);
				const inflight = await db.query<{ count: string }>(
					`SELECT count(*)::text AS count FROM ${requests(db)} WHERE group_key=$1 AND status='started'`,
					[binding.key],
				);
				const decision = decideQuotaAdmission(
					binding.policy,
					now,
					Number(group.last_observed_ms),
					Number(group.cooldown_until_ms),
					group.manual_hold,
					Number(recent.rows[0]?.count),
					recent.rows[0]?.oldest ? Number(recent.rows[0].oldest) : null,
					Number(inflight.rows[0]?.count),
					head.rows[0]?.id === id,
				);
				if (!decision.allowed)
					return {
						allowed: false,
						reason: decision.reason,
						permitId: null,
						startByMs: null,
						retryAtMs: decision.retryAtMs,
					};
				const permitId = randomUUID(),
					startByMs = now + binding.policy.startSlackMs;
				const changed = await db.query<RequestRow>(
					`UPDATE ${requests(db)} SET status='started',permit_id=$3,admitted_at_ms=$4,start_by_ms=$5,permit_actor_id=$6
			 WHERE tenant_id=$1 AND id=$2 AND status='queued' RETURNING *`,
					[p.tenantId, id, permitId, now, startByMs, p.actorId],
				);
				if (!changed.rows[0]) throw new Error('Global permit admission conflict.');
				await db.query(`UPDATE ${groups(db)} SET last_observed_ms=$2 WHERE group_key=$1`, [
					binding.key,
					now,
				]);
				await record(db, p, changed.rows[0], 'governor_admitted');
				return { allowed: true, reason: null, permitId, startByMs, retryAtMs: null };
			},
		);
	}
	/** Last-mile one-use gate: host must call immediately before sending;
	 * after consume an unknown outcome keeps concurrency occupied. */
	async consumePermit(p: Principal, id: string, permitId: string) {
		const visible = await find(this.db, p, id);
		if (!visible) return false;
		await this.access(p, visible.credential_ref, visible.upstream_target, 'admit');
		const binding = await this.binding(p, visible.credential_ref, visible.upstream_target);
		if (binding.key !== visible.group_key) return false;
		const changed = await this.db.query(
			`WITH mode AS(SELECT singleton FROM ${runtimeMode(this.db)} WHERE singleton=1 AND mode='postgres' FOR SHARE),locked AS(SELECT group_key,cooldown_until_ms,manual_hold,last_observed_ms,policy_revision FROM ${groups(this.db)} WHERE group_key=$5 AND EXISTS(SELECT 1 FROM mode) FOR UPDATE)
		 UPDATE ${requests(this.db)} r SET consumed_at_ms=floor(extract(epoch FROM clock_timestamp())*1000) FROM locked g
		 WHERE r.tenant_id=$1 AND r.id=$2 AND r.status='started' AND r.permit_id=$3 AND r.permit_actor_id=$4 AND r.consumed_at_ms IS NULL
		 AND r.group_key=g.group_key AND g.policy_revision=$6 AND NOT g.manual_hold
		 AND g.cooldown_until_ms<=floor(extract(epoch FROM clock_timestamp())*1000) AND g.last_observed_ms<=floor(extract(epoch FROM clock_timestamp())*1000)
		 AND r.start_by_ms>=floor(extract(epoch FROM clock_timestamp())*1000) RETURNING r.id`,
			[p.tenantId, id, permitId, p.actorId, binding.key, binding.policy.revision],
		);
		return changed.rowCount === 1;
	}
	async complete(
		p: Principal,
		id: string,
		permitId: string,
		receiptId: string,
		idempotencyKey: string,
	) {
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.access(p, visible.credential_ref, visible.upstream_target, 'complete');
		if (
			visible.permit_id !== permitId ||
			visible.admitted_at_ms === null ||
			visible.consumed_at_ms === null
		)
			throw new RateGovernorError(404, 'GOVERNOR_PERMIT_MISSING', 'Start permit unavailable.');
		const raw = await this.readReceipt(p, visible.request_id, permitId, receiptId);
		if (!raw || raw.receiptId !== receiptId)
			throw new RateGovernorError(
				404,
				'GOVERNOR_RECEIPT_MISSING',
				'Actual upstream completion unavailable.',
			);
		const receipt = verifyGovernorReceipt(
			{
				tenantId: p.tenantId,
				requestId: visible.request_id,
				permitId,
				target: visible.upstream_target,
				admittedAtMs: Number(visible.consumed_at_ms),
			},
			raw,
			Date.now(),
		);
		const receiptDigest = checksum(receipt);
		return await this.coordinator.execute(
			{ ...p, operation: 'f58.complete', idempotencyKey, request: { id, permitId, receiptDigest } },
			async (db) => {
				const group = await lockGroup(db, visible.group_key),
					row = await find(db, p, id, true);
				if (!row || row.status !== 'started' || row.permit_id !== permitId)
					throw new RateGovernorError(
						409,
						'GOVERNOR_COMPLETION_CONFLICT',
						'Request completed or changed.',
					);
				const now = await clockMs(db);
				const retry =
					receipt.httpStatus === 429
						? retryAfterCooldown(
								receipt.retryAfter,
								Math.max(now, Number(group.last_observed_ms)),
								group.consecutive_429 + 1,
								randomInt(0, 500),
							)
						: null;
				const changed = await db.query<RequestRow>(
					`UPDATE ${requests(db)} SET status='completed',receipt_json=$3::jsonb,receipt_digest=$4
			 WHERE tenant_id=$1 AND id=$2 AND status='started' RETURNING *`,
					[p.tenantId, id, canonicalNrj8nJson(receipt), receiptDigest],
				);
				if (!changed.rows[0]) throw new Error('Global permit settlement conflict.');
				await db.query(
					`UPDATE ${groups(db)} SET last_observed_ms=GREATEST(last_observed_ms,$2),cooldown_until_ms=GREATEST(cooldown_until_ms,$3),
			 manual_hold=manual_hold OR $4,consecutive_429=$5,observed_429_count=observed_429_count+$6 WHERE group_key=$1`,
					[
						visible.group_key,
						now,
						retry?.cooldownUntilMs ?? 0,
						retry?.manualHold ?? false,
						retry ? group.consecutive_429 + 1 : 0,
						retry ? 1 : 0,
					],
				);
				await record(db, p, changed.rows[0], 'governor_completed');
				return dto(changed.rows[0]);
			},
		);
	}
	async update(p: Principal, id: string, idempotencyKey: string, raw: unknown) {
		UpdateRateGovernorSchema.parse(raw);
		const visible = await find(this.db, p, id);
		if (!visible) return null;
		await this.access(p, visible.credential_ref, visible.upstream_target, 'cancel');
		return await this.coordinator.execute(
			{ ...p, operation: 'f58.cancel', idempotencyKey, request: { id } },
			async (db) => {
				await lockGroup(db, visible.group_key);
				const row = await find(db, p, id, true);
				if (!row || row.status !== 'queued')
					throw new RateGovernorError(
						409,
						'GOVERNOR_REQUEST_STARTED',
						'Started requests require actual completion receipt.',
					);
				const changed = await db.query<RequestRow>(
					`UPDATE ${requests(db)} SET status='cancelled' WHERE tenant_id=$1 AND id=$2 AND status='queued' RETURNING *`,
					[p.tenantId, id],
				);
				if (!changed.rows[0]) throw new Error('Cancel request conflict.');
				await record(db, p, changed.rows[0], 'governor_cancelled');
				return dto(changed.rows[0]);
			},
		);
	}
	async remove(p: Principal, id: string, idempotencyKey: string) {
		return await this.update(p, id, idempotencyKey, { action: 'cancel' });
	}
}
export {
	quotaIdentity,
	decideQuotaAdmission,
	retryAfterCooldown,
	verifyGovernorReceipt,
	effectivePriority,
};
export type { GlobalQuotaPolicy, GovernorReceipt };
