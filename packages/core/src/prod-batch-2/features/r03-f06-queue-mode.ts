import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	computeScaleDecision,
	type QueueTelemetry,
	type ScalingPolicy,
	validateScalingPolicy,
} from './r03-f06-scaling-decision';

export const CreateAutoscalingPolicySchema = z
	.object({
		queueName: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/),
		minWorkers: z.number().int().min(1).max(500).default(1),
		maxWorkers: z.number().int().min(1).max(1000).default(20),
		targetJobsPerWorker: z.number().int().min(1).max(1000).default(25),
		memoryCeilingMb: z.number().int().min(128).max(4096).default(512),
		scaleUpStep: z.number().int().min(1).max(100).default(5),
		scaleDownStep: z.number().int().min(1).max(100).default(2),
		cooldownMs: z.number().int().min(0).max(600_000).default(60_000),
		telemetryMaxAgeMs: z.number().int().min(100).max(60_000).default(10_000),
	})
	.strict();

export const UpdateAutoscalingPolicySchema = z
	.object({
		version: z.number().int().min(1).max(2_147_483_646),
		paused: z.boolean(),
	})
	.strict();

export class AutoscalingValidationError extends Error {
	constructor(
		message: string,
		readonly code = 'AUTOSCALING_CONFIG_INVALID',
		readonly statusCode = 400,
	) {
		super(message);
		this.name = 'AutoscalingValidationError';
	}
}

export function computeDesiredWorkers(params: {
	minWorkers: number;
	maxWorkers: number;
	currentQueueDepth: number;
	targetJobsPerWorker: number;
}): number {
	const { minWorkers, maxWorkers, currentQueueDepth, targetJobsPerWorker } = params;
	if (
		!Number.isSafeInteger(minWorkers) ||
		minWorkers < 1 ||
		!Number.isSafeInteger(maxWorkers) ||
		maxWorkers < minWorkers ||
		!Number.isSafeInteger(currentQueueDepth) ||
		currentQueueDepth < 0 ||
		!Number.isSafeInteger(targetJobsPerWorker) ||
		targetJobsPerWorker < 1
	) {
		throw new AutoscalingValidationError('Invalid worker bounds.');
	}
	return Math.max(
		minWorkers,
		Math.min(maxWorkers, Math.ceil(currentQueueDepth / targetJobsPerWorker)),
	);
}

type Principal = { tenantId: string; actorId: string };
type Action = 'read' | 'configure' | 'reconcile' | 'dispatch';
export type QueueScaleAuthorizer = (
	principal: Principal,
	queueName: string,
	action: Action,
) => Promise<boolean>;
export const QueueProviderFenceSchema = z
	.object({
		deploymentUid: z.string().min(1).max(255),
		generation: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
		priorOperation: z.string().max(1024).nullable(),
	})
	.strict();
export type QueueProviderFence = z.infer<typeof QueueProviderFenceSchema>;
export type QueueTelemetryProvider = (
	principal: Principal,
	queueName: string,
) => Promise<{
	telemetry: QueueTelemetry;
	maxAuthorizedWorkers: number;
	providerFence?: QueueProviderFence;
}>;

type Decision = ReturnType<typeof computeScaleDecision>;
type PolicyConfig = z.infer<typeof CreateAutoscalingPolicySchema>;
export type AutoscalingPolicyPayload = PolicyConfig & {
	lastScaleAtMs: number | null;
	lastDecision: Decision | null;
};
interface PolicyRow extends Record<string, unknown> {
	id: string;
	queue_name: string;
	status: string;
	version: number;
	payload_json: AutoscalingPolicyPayload;
	audit_checksum: string;
}
interface IntentRow extends Record<string, unknown> {
	id: string;
	queue_name: string;
	policy_id: string;
	expected_workers: number;
	desired_workers: number;
	status: string;
	lease_id: string | null;
	dispatched_at: string | Date | null;
	provider_fence: QueueProviderFence | null;
}

export interface QueueScaleReceipt {
	operationId: string;
	tenantId: string;
	queueName: string;
	desiredWorkers: number;
	receiptId: string;
	applied: true;
	providerEvidence?: {
		deploymentUid: string;
		generation: number;
		resourceVersion: string;
		markerDigest: string;
	};
}
export interface QueueScaleRequest {
	operationId: string;
	tenantId: string;
	queueName: string;
	expectedWorkers: number;
	desiredWorkers: number;
	providerFence?: QueueProviderFence;
}
export interface QueueScaleAdapter {
	lookup(request: QueueScaleRequest): Promise<QueueScaleReceipt | null>;
	apply(request: QueueScaleRequest): Promise<QueueScaleReceipt>;
}

const policies = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_core_f06_state_f06');
const intents = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_scale_intents_f06');
const checksum = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
const policyChecksum = (
	tenantId: string,
	id: string,
	status: string,
	version: number,
	payload: AutoscalingPolicyPayload,
) => checksum({ tenantId, id, status, version, payload });

async function requireAccess(
	authorize: QueueScaleAuthorizer,
	principal: Principal,
	queueName: string,
	action: Action,
) {
	if (
		!principal.tenantId ||
		!principal.actorId ||
		!(await authorize(principal, queueName, action))
	) {
		throw new AutoscalingValidationError('Queue access denied.', 'QUEUE_ACCESS_DENIED', 403);
	}
}

async function readPolicy(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	const result = await db.query<PolicyRow>(
		`SELECT id,queue_name,status,version,payload_json,audit_checksum FROM ${policies(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[tenantId, id],
	);
	const row = result.rows[0];
	if (
		row &&
		row.audit_checksum !==
			policyChecksum(tenantId, row.id, row.status, row.version, row.payload_json)
	)
		throw new AutoscalingValidationError(
			'Scaling policy checksum mismatch.',
			'POLICY_INTEGRITY_FAILED',
			409,
		);
	return row ?? null;
}

async function audit(db: SqlQueryExecutor, principal: Principal, id: string, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...principal,
		featureId: 'R03-F06',
		entityId: id,
		action,
		latencyMs: 0,
	});
}

function validateScaleReceipt(request: QueueScaleRequest, receipt: QueueScaleReceipt): void {
	if (
		!receipt.applied ||
		receipt.operationId !== request.operationId ||
		receipt.tenantId !== request.tenantId ||
		receipt.queueName !== request.queueName ||
		receipt.desiredWorkers !== request.desiredWorkers ||
		typeof receipt.receiptId !== 'string' ||
		!receipt.receiptId ||
		receipt.receiptId.length > 255 ||
		(request.providerFence !== undefined &&
			(!receipt.providerEvidence ||
				receipt.providerEvidence.deploymentUid !== request.providerFence.deploymentUid ||
				receipt.providerEvidence.generation !== request.providerFence.generation + 1 ||
				typeof receipt.providerEvidence.resourceVersion !== 'string' ||
				!receipt.providerEvidence.resourceVersion ||
				receipt.providerEvidence.resourceVersion.length > 255 ||
				typeof receipt.providerEvidence.markerDigest !== 'string' ||
				!/^[a-f0-9]{64}$/.test(receipt.providerEvidence.markerDigest) ||
				receipt.receiptId !== 'k8s:' + receipt.providerEvidence.markerDigest))
	) {
		throw new AutoscalingValidationError('Invalid scaler receipt.', 'SCALE_RECEIPT_INVALID', 502);
	}
}

/** All decisions use server-owned telemetry and caps. External scaler calls
 * are forbidden in mutation callbacks. An applied receipt is not inferred
 * from a requested replica count or an unavailable provider. */
export class QueueModeAutoscalingService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: QueueScaleAuthorizer,
		private readonly observe: QueueTelemetryProvider,
	) {}

	async create(principal: Principal, idempotencyKey: string, raw: unknown) {
		const config = CreateAutoscalingPolicySchema.parse(raw);
		validateScalingPolicy(config);
		await requireAccess(this.authorize, principal, config.queueName, 'configure');
		return await this.coordinator.execute(
			{
				...principal,
				operation: 'f06.create',
				idempotencyKey,
				request: { ...config },
			},
			async (db) => {
				await requireAccess(this.authorize, principal, config.queueName, 'configure');
				const id = randomUUID();
				const payload: AutoscalingPolicyPayload = {
					...config,
					lastScaleAtMs: null,
					lastDecision: null,
				};
				const inserted = await db.query(
					`INSERT INTO ${policies(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
				 VALUES ($1,$2,$3,'active',$4::jsonb,$5) ON CONFLICT(tenant_id,queue_name) DO NOTHING RETURNING id`,
					[
						id,
						principal.tenantId,
						id,
						canonicalNrj8nJson(payload),
						policyChecksum(principal.tenantId, id, 'active', 1, payload),
					],
				);
				if (inserted.rowCount !== 1)
					throw new AutoscalingValidationError(
						'Queue policy already exists.',
						'QUEUE_POLICY_EXISTS',
						409,
					);
				await audit(db, principal, id, 'policy_created');
				return { id, version: 1 };
			},
		);
	}

	async getById(principal: Principal, id: string) {
		const row = await readPolicy(this.db, principal.tenantId, id);
		if (!row) return null;
		await requireAccess(this.authorize, principal, row.queue_name, 'read');
		return row;
	}

	async findByQueue(principal: Principal, queueName: string) {
		await requireAccess(this.authorize, principal, queueName, 'read');
		const row = (
			await this.db.query<{ id: string }>(
				`SELECT id FROM ${policies(this.db)} WHERE tenant_id=$1 AND queue_name=$2`,
				[principal.tenantId, queueName],
			)
		).rows[0];
		return row ? await this.snapshot(principal, row.id) : null;
	}
	async snapshot(principal: Principal, id: string) {
		const row = await this.getById(principal, id);
		if (!row) return null;
		const newest = (
			await this.db.query<{
				id: string;
				status: string;
				expected_workers: number;
				desired_workers: number;
			}>(
				`SELECT id,status,expected_workers,desired_workers FROM ${intents(this.db)} WHERE tenant_id=$1 AND policy_id=$2 ORDER BY created_at DESC,id DESC LIMIT 1`,
				[principal.tenantId, id],
			)
		).rows[0];
		const confirmed = await readPolicy(this.db, principal.tenantId, id);
		if (!confirmed || confirmed.version !== row.version)
			throw new AutoscalingValidationError(
				'Queue policy changed; retry snapshot.',
				'VERSION_CONFLICT',
				409,
			);
		return {
			id: row.id,
			queueName: row.queue_name,
			version: row.version,
			status: row.status,
			policy: row.payload_json,
			intent: newest
				? {
						id: newest.id,
						status: newest.status,
						expectedWorkers: newest.expected_workers,
						desiredWorkers: newest.desired_workers,
					}
				: null,
		};
	}

	async update(principal: Principal, id: string, idempotencyKey: string, raw: unknown) {
		const input = UpdateAutoscalingPolicySchema.parse(raw);
		const previous = await readPolicy(this.db, principal.tenantId, id);
		if (!previous) return null;
		await requireAccess(this.authorize, principal, previous.queue_name, 'configure');
		return await this.coordinator.execute(
			{
				...principal,
				operation: 'f06.configure',
				idempotencyKey,
				request: { id, ...input },
			},
			async (db) => {
				const row = await readPolicy(db, principal.tenantId, id, true);
				if (!row || row.version !== input.version)
					throw new AutoscalingValidationError('Policy version changed.', 'VERSION_CONFLICT', 409);
				await requireAccess(this.authorize, principal, row.queue_name, 'configure');
				const pending = await db.query(
					`SELECT id FROM ${intents(db)} WHERE tenant_id=$1 AND policy_id=$2 AND status='queued'`,
					[principal.tenantId, id],
				);
				if (pending.rowCount)
					throw new AutoscalingValidationError(
						'Wait for previous scale receipt.',
						'SCALE_PENDING',
						409,
					);
				const state = input.paused ? 'paused' : 'active';
				await db.query(
					`UPDATE ${policies(db)} SET status=$3,version=version+1,updated_at=clock_timestamp(),audit_checksum=$4 WHERE tenant_id=$1 AND id=$2`,
					[
						principal.tenantId,
						id,
						state,
						policyChecksum(principal.tenantId, id, state, row.version + 1, row.payload_json),
					],
				);
				await audit(db, principal, id, input.paused ? 'policy_paused' : 'policy_resumed');
				return { id, version: row.version + 1, status: state };
			},
		);
	}

	async reconcile(
		principal: Principal,
		id: string,
		idempotencyKey: string,
		expectedVersion: number,
	) {
		const visible = await readPolicy(this.db, principal.tenantId, id);
		if (!visible) return null;
		await requireAccess(this.authorize, principal, visible.queue_name, 'reconcile');
		// Provider failure does not invent a fallback worker or a telemetry sample.
		let sample: Awaited<ReturnType<QueueTelemetryProvider>> | null = null;
		try {
			sample = await this.observe(principal, visible.queue_name);
		} catch {
			/* fail closed */
		}
		return await this.coordinator.execute(
			{
				...principal,
				operation: 'f06.reconcile',
				idempotencyKey,
				request: { id, expectedVersion },
			},
			async (db) => {
				const row = await readPolicy(db, principal.tenantId, id, true);
				if (!row || row.version !== expectedVersion)
					throw new AutoscalingValidationError('Policy version changed.', 'VERSION_CONFLICT', 409);
				await requireAccess(this.authorize, principal, row.queue_name, 'reconcile');
				if (row.status === 'paused')
					return { id, version: row.version, reason: 'paused', intentId: null };
				const pending = await db.query<{ id: string }>(
					`SELECT id FROM ${intents(db)} WHERE tenant_id=$1 AND policy_id=$2 AND status='queued'`,
					[principal.tenantId, id],
				);
				if (pending.rows[0])
					return {
						id,
						version: row.version,
						reason: 'pending_receipt',
						intentId: pending.rows[0].id,
					};
				const now = Date.now();
				const decision = sample
					? computeScaleDecision(
							row.payload_json,
							sample.telemetry,
							now,
							row.payload_json.lastScaleAtMs,
							sample.maxAuthorizedWorkers,
						)
					: null;
				let intentId: string | null = null;
				if (sample && decision?.desiredWorkers !== null && decision?.desiredWorkers !== undefined) {
					intentId = randomUUID();
					await db.query(
						`INSERT INTO ${intents(db)}(id,tenant_id,policy_id,queue_name,expected_workers,desired_workers,provider_fence,status)
				 VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,'queued')`,
						[
							intentId,
							principal.tenantId,
							id,
							row.queue_name,
							sample.telemetry.readyWorkers,
							decision.desiredWorkers,
							sample.providerFence
								? canonicalNrj8nJson(QueueProviderFenceSchema.parse(sample.providerFence))
								: null,
						],
					);
				}
				const payload = { ...row.payload_json, lastDecision: decision };
				const state =
					sample &&
					decision?.reason !== 'stale_telemetry' &&
					decision?.reason !== 'capacity_conflict'
						? 'active'
						: 'degraded';
				await db.query(
					`UPDATE ${policies(db)} SET payload_json=$3::jsonb,status=$4,audit_checksum=$5,version=version+1,updated_at=clock_timestamp()
				WHERE tenant_id=$1 AND id=$2`,
					[
						principal.tenantId,
						id,
						canonicalNrj8nJson(payload),
						state,
						policyChecksum(principal.tenantId, id, state, row.version + 1, payload),
					],
				);
				await audit(db, principal, id, intentId ? 'scale_queued' : 'scale_held');
				return {
					id,
					version: row.version + 1,
					reason: decision?.reason ?? 'provider_unavailable',
					intentId,
				};
			},
		);
	}

	/** A provider must implement idempotent operationId and verify current
	 * workload/authorization/cap atomically with its own scaling operation. */
	async dispatch(principal: Principal, intentId: string, adapter: QueueScaleAdapter) {
		const found = await this.db.query<IntentRow>(
			`SELECT * FROM ${intents(this.db)} WHERE tenant_id=$1 AND id=$2`,
			[principal.tenantId, intentId],
		);
		const expected = found.rows[0];
		if (!expected || expected.status !== 'queued') return null;
		await requireAccess(this.authorize, principal, expected.queue_name, 'dispatch');
		const leaseId = randomUUID();
		const claimed = await this.db.query<IntentRow>(
			`UPDATE ${intents(this.db)} SET lease_id=$3,lease_until=clock_timestamp()+interval '60 seconds'
			 WHERE tenant_id=$1 AND id=$2 AND status='queued' AND (lease_until IS NULL OR lease_until<=clock_timestamp()) RETURNING *`,
			[principal.tenantId, intentId, leaseId],
		);
		const intent = claimed.rows[0];
		if (!intent) return null;
		const request: QueueScaleRequest = {
			operationId: intentId,
			tenantId: principal.tenantId,
			queueName: intent.queue_name,
			expectedWorkers: intent.expected_workers,
			desiredWorkers: intent.desired_workers,
			...(intent.provider_fence
				? { providerFence: QueueProviderFenceSchema.parse(intent.provider_fence) }
				: {}),
		};
		// On a retry, query the same durable operation before evaluating new telemetry.
		// This permits recovery after the provider applied but the process lost its lease.
		let receipt = intent.dispatched_at === null ? null : await adapter.lookup(request);
		if (!receipt) {
			const sample = await this.observe(principal, intent.queue_name);
			const visible = await readPolicy(this.db, principal.tenantId, intent.policy_id);
			if (!visible || visible.status === 'paused')
				throw new AutoscalingValidationError('Policy not active.', 'SCALE_HELD', 409);
			const decision = computeScaleDecision(
				visible.payload_json,
				sample.telemetry,
				Date.now(),
				visible.payload_json.lastScaleAtMs,
				sample.maxAuthorizedWorkers,
			);
			if (
				decision.desiredWorkers !== intent.desired_workers ||
				sample.telemetry.readyWorkers !== intent.expected_workers ||
				canonicalNrj8nJson(sample.providerFence ?? null) !==
					canonicalNrj8nJson(request.providerFence ?? null)
			) {
				// A definitively unsent intent may be superseded. An ambiguous dispatch
				// stays queued for receipt recovery rather than risking a second operation.
				if (intent.dispatched_at === null) {
					await this.coordinator.execute(
						{
							...principal,
							operation: 'f06.supersede',
							idempotencyKey: intentId,
							request: { intentId },
						},
						async (db) => {
							await readPolicy(db, principal.tenantId, intent.policy_id, true);
							const canceled = await db.query(
								`UPDATE ${intents(db)} SET status='superseded',lease_id=NULL,lease_until=NULL
							 WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND lease_until>clock_timestamp()
							 AND status='queued' AND dispatched_at IS NULL RETURNING id`,
								[principal.tenantId, intentId, leaseId],
							);
							if (canceled.rowCount !== 1)
								throw new AutoscalingValidationError(
									'Scale lease expired.',
									'SCALE_LEASE_EXPIRED',
									409,
								);
							await audit(db, principal, intent.policy_id, 'scale_superseded');
							return { intentId };
						},
					);
					return { status: 'superseded', intentId };
				}
				return { status: 'held', intentId };
			}
			const marked = await this.db.query(
				`UPDATE ${intents(this.db)} SET dispatched_at=COALESCE(dispatched_at,clock_timestamp())
				WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND lease_until>clock_timestamp() AND status='queued' RETURNING id`,
				[principal.tenantId, intentId, leaseId],
			);
			if (marked.rowCount !== 1)
				throw new AutoscalingValidationError('Scale lease expired.', 'SCALE_LEASE_EXPIRED', 409);
			await requireAccess(this.authorize, principal, intent.queue_name, 'dispatch');
			receipt = await adapter.apply(request);
		}
		validateScaleReceipt(request, receipt);
		return (
			await this.coordinator.execute(
				{
					...principal,
					operation: 'f06.receipt',
					idempotencyKey: intentId,
					request: { intentId, receiptDigest: checksum(receipt) },
				},
				async (db) => {
					const policy = await readPolicy(db, principal.tenantId, intent.policy_id, true);
					if (!policy) throw new Error('Scale policy disappeared.');
					await requireAccess(this.authorize, principal, policy.queue_name, 'dispatch');
					const applied = await db.query(
						`UPDATE ${intents(db)} SET status='applied',receipt_digest=$4,provider_receipt=$5::jsonb,applied_at=clock_timestamp(),lease_id=NULL,lease_until=NULL
				 WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND lease_until>clock_timestamp() AND status='queued' RETURNING id`,
						[principal.tenantId, intentId, leaseId, checksum(receipt), canonicalNrj8nJson(receipt)],
					);
					if (applied.rowCount !== 1)
						throw new AutoscalingValidationError(
							'Scale lease expired.',
							'SCALE_LEASE_EXPIRED',
							409,
						);
					const payload = { ...policy.payload_json, lastScaleAtMs: Date.now() };
					await db.query(
						`UPDATE ${policies(db)} SET status='active',payload_json=$3::jsonb,audit_checksum=$4,version=version+1,updated_at=clock_timestamp()
				WHERE tenant_id=$1 AND id=$2`,
						[
							principal.tenantId,
							policy.id,
							canonicalNrj8nJson(payload),
							policyChecksum(principal.tenantId, policy.id, 'active', policy.version + 1, payload),
						],
					);
					await audit(db, principal, policy.id, 'scale_applied');
					return { status: 'applied', intentId };
				},
			)
		).result;
	}
}

export type { QueueTelemetry, ScalingPolicy };
export { computeScaleDecision, validateScalingPolicy };
