import { createHmac } from 'node:crypto';
import { z } from 'zod';

import {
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
import { PostgresBatch2FeatureRepository } from '../db/batch2-postgres-repository';
import {
	type EncryptedPreviewPlan,
	type ReplayOperation,
	REPLAY_PREVIEW_ABI,
	canonicalReplayJson,
	replayDigest,
	parseReplayPlan,
	sealPreviewPlan,
	openPreviewPlan,
	executeReplayPreview,
} from './r03-f08-preview-engine';

const FEATURE_CODE = 'R03-F08';
const CLOUD_EVENT_TYPE = 'com.kestrel.r03.replay_dead_letter_debugger.v1';
const TOPIC = 'nrj8n.replay.preview';
const Ref = z
	.string()
	.min(1)
	.max(255)
	.regex(/^[A-Za-z0-9_.:-]+$/);
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
export type DeadLetterState = 'quarantined' | 'preview_queued' | 'previewed';
export type ReplayJobAction = 'preview';
export const CreateReplayJobSchema = z
	.object({
		workflowId: Ref,
		executionId: Ref,
		failureCode: Ref,
		originalPayloadRef: Ref,
		originalPayloadDigest: Digest,
		maxReplayAttempts: z.number().int().min(1).max(10).default(3),
		sandboxMemoryLimitMb: z.number().int().min(32).max(256).default(64),
		sandboxCpuTimeoutMs: z.number().int().min(50).max(5000).default(2000),
	})
	.strict();
export const UpdateReplayJobSchema = z
	.object({
		version: z.number().int().positive(),
		action: z.literal('preview'),
		abi: z.literal(REPLAY_PREVIEW_ABI),
		operations: z.array(z.unknown()).max(32),
	})
	.strict();
export type CreateReplayJobInput = z.input<typeof CreateReplayJobSchema>;
export type ParsedCreateReplayJobInput = z.output<typeof CreateReplayJobSchema>;
export type UpdateReplayJobInput = z.input<typeof UpdateReplayJobSchema>;
export type ParsedUpdateReplayJobInput = z.output<typeof UpdateReplayJobSchema>;
export interface ReplayDebuggerPrincipal {
	tenantId: string;
	actorId: string;
}
export interface ReplayDebuggerPayload extends ParsedCreateReplayJobInput {
	createdBy: string;
	requestDigest: string;
	replayAttempts: number;
	deadLetterState: DeadLetterState;
	planDigest?: string;
	encryptedPlan?: EncryptedPreviewPlan;
	planVersion?: number;
	previewResult?: {
		abi: typeof REPLAY_PREVIEW_ABI;
		outputDigest: string;
		stepCount: number;
		changedPaths: readonly string[];
	};
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}
export interface ReplayDebuggerServiceOptions {
	repo: PostgresBatch2FeatureRepository<ReplayDebuggerPayload>;
	ledger: PostgresUsageLedgerRepository;
}
export class ReplayDebuggerError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'ReplayDebuggerError';
	}
}
type Job = FeatureStateRow<ReplayDebuggerPayload>;
export function assertReplayJobIntegrity(row: Job) {
	if (
		row.auditChecksum !== sha256Canonical(row.payload) ||
		row.status !== row.payload.deadLetterState ||
		!Number.isInteger(row.payload.replayAttempts) ||
		row.payload.replayAttempts < 0 ||
		row.payload.replayAttempts > row.payload.maxReplayAttempts ||
		(row.status === 'preview_queued' && row.payload.planVersion !== row.version)
	)
		throw new ReplayDebuggerError(
			409,
			'REPLAY_INTEGRITY_FAILED',
			'Replay evidence is inconsistent.',
		);
}
export async function listOwnReplayJobs(
	db: SqlQueryExecutor,
	principal: ReplayDebuggerPrincipal,
	limit: number,
	offset: number,
) {
	requirePrincipal(principal);
	if (
		!Number.isSafeInteger(limit) ||
		limit < 1 ||
		limit > 100 ||
		!Number.isSafeInteger(offset) ||
		offset < 0 ||
		offset > 1000000
	)
		throw new ReplayDebuggerError(400, 'INVALID_PAGE', 'Invalid replay page.');
	const ids = await db.query<{ id: string }>(
		`SELECT id FROM ${qualifyNrj8nTable(db, 'nrj8n_core_f08_state_f08')}
		WHERE tenant_id=$1 AND payload_json->>'createdBy'=$2 ORDER BY updated_at DESC,id DESC LIMIT $3 OFFSET $4`,
		[principal.tenantId, principal.actorId, limit, offset],
	);
	const repo = repoFor(db);
	const result: Job[] = [];
	for (const { id } of ids.rows) {
		const row = await repo.findById(principal.tenantId, id);
		if (row && row.payload.createdBy === principal.actorId) {
			assertReplayJobIntegrity(row);
			result.push(row);
		}
	}
	return result;
}
export type ReplayAuthorizer = (
	principal: ReplayDebuggerPrincipal,
	source: {
		workflowId: string;
		executionId: string;
		originalPayloadRef: string;
		originalPayloadDigest: string;
	},
	action: 'capture' | 'preview' | 'run',
) => Promise<boolean>;
export type ReplayPayloadLoader = (scope: {
	tenantId: string;
	workflowId: string;
	executionId: string;
	ref: string;
	digest: string;
	signal: AbortSignal;
}) => Promise<unknown>;
export type ReplayPreviewRunner = (request: {
	input: unknown;
	operations: readonly ReplayOperation[];
	memoryLimitMb: number;
	timeoutMs: number;
	signal: AbortSignal;
}) => Promise<unknown>;

function repoFor(db: SqlQueryExecutor) {
	return new PostgresBatch2FeatureRepository<ReplayDebuggerPayload>(db, 'nrj8n_core_f08_state_f08');
}
function requirePrincipal(principal: ReplayDebuggerPrincipal) {
	for (const value of [principal.tenantId, principal.actorId])
		if (
			typeof value !== 'string' ||
			!value.trim() ||
			Buffer.byteLength(value, 'utf8') > 255 ||
			value.includes('\0')
		)
			throw new ReplayDebuggerError(400, 'INVALID_SCOPE', 'Invalid replay scope.');
}
function sourceFor(payload: ParsedCreateReplayJobInput) {
	return {
		workflowId: payload.workflowId,
		executionId: payload.executionId,
		originalPayloadRef: payload.originalPayloadRef,
		originalPayloadDigest: payload.originalPayloadDigest,
	};
}
function event(tenantId: string, payload: Omit<ReplayDebuggerPayload, 'cloudEvent'>) {
	return buildCloudEventEnvelope({
		type: CLOUD_EVENT_TYPE,
		source: '/nrj8n/replay/preview',
		tenantId,
		subject: payload.executionId,
		data: {
			workflowId: payload.workflowId,
			executionId: payload.executionId,
			deadLetterState: payload.deadLetterState,
			replayAttempts: payload.replayAttempts,
			maxReplayAttempts: payload.maxReplayAttempts,
			degradedFallbackUsed: payload.degradedFallbackUsed,
		},
	});
}
async function lockJob(db: SqlQueryExecutor, tenantId: string, id: string) {
	const r = await db.query(
		`SELECT id FROM ${qualifyNrj8nTable(db, 'nrj8n_core_f08_state_f08')} WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
		[tenantId, id],
	);
	const row = await repoFor(db).findById(tenantId, id);
	if (r.rowCount !== 1 || !row)
		throw new ReplayDebuggerError(404, 'REPLAY_JOB_NOT_FOUND', 'Replay job not found.');
	assertReplayJobIntegrity(row);
	return row;
}

export class ReplayDebuggerService {
	constructor(private readonly options: ReplayDebuggerServiceOptions) {}
	async list(tenantId: string, limit = 50, offset = 0) {
		return await this.options.repo.listByTenant(tenantId, limit, offset);
	}
	async getById(tenantId: string, id: string) {
		return await this.options.repo.findById(tenantId, id);
	}
	async remove(principal: ReplayDebuggerPrincipal, id: string): Promise<boolean> {
		const row = await this.options.repo.findById(principal.tenantId, id);
		if (!row || row.payload.createdBy !== principal.actorId) return false;
		throw new ReplayDebuggerError(
			409,
			'REPLAY_HISTORY_IMMUTABLE',
			'Captured failure cannot be deleted.',
		);
	}
}

/** Reuses trusted failure-journal references (F41/F57); never accepts raw
 * execution payload as proof that a failed execution actually exists. */
export async function captureReplayJobTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: ReplayDebuggerPrincipal,
	key: string,
	raw: CreateReplayJobInput,
	authorize: ReplayAuthorizer,
) {
	requirePrincipal(principal);
	const input = CreateReplayJobSchema.parse(raw);
	if (!(await authorize(principal, sourceFor(input), 'capture')))
		throw new ReplayDebuggerError(
			403,
			'REPLAY_SOURCE_FORBIDDEN',
			'Failed execution not authorized.',
		);
	const digest = sha256Canonical({ actorId: principal.actorId, input });
	return await coordinator.execute(
		{ ...principal, operation: 'nrj8n.replay.capture', idempotencyKey: key, request: { digest } },
		async (db) => {
			const repo = repoFor(db),
				prior = await repo.findByIdempotencyKey(principal.tenantId, key);
			if (!(await authorize(principal, sourceFor(input), 'capture')))
				throw new ReplayDebuggerError(
					403,
					'REPLAY_SOURCE_FORBIDDEN',
					'Failed execution not authorized.',
				);
			const replay = (record: Job) => {
				assertReplayJobIntegrity(record);
				if (
					record.payload.requestDigest !== digest ||
					record.payload.createdBy !== principal.actorId
				)
					throw new ReplayDebuggerError(
						409,
						'IDEMPOTENCY_PAYLOAD_CONFLICT',
						'Replay key belongs to another request.',
					);
				return { jobId: record.id, version: record.version, state: record.status };
			};
			if (prior) return replay(prior);
			const data: Omit<ReplayDebuggerPayload, 'cloudEvent'> = {
				...input,
				createdBy: principal.actorId,
				requestDigest: digest,
				replayAttempts: 0,
				deadLetterState: 'quarantined',
				degradedFallbackUsed: false,
			};
			const payload: ReplayDebuggerPayload = {
				...data,
				cloudEvent: event(principal.tenantId, data),
			};
			const created = await repo.createIdempotent({
				tenantId: principal.tenantId,
				idempotencyKey: key,
				status: 'quarantined',
				payload,
				auditChecksum: sha256Canonical(payload),
			});
			if (created.deduplicated) return replay(created.record);
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: FEATURE_CODE,
				entityId: created.record.id,
				action: 'capture',
				latencyMs: 0,
			});
			return {
				jobId: created.record.id,
				version: created.record.version,
				state: created.record.status,
			};
		},
	);
}

export async function queueReplayPreviewTransaction(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	principal: ReplayDebuggerPrincipal,
	id: string,
	key: string,
	raw: UpdateReplayJobInput,
	encryptionKey: string,
	authorize: ReplayAuthorizer,
) {
	requirePrincipal(principal);
	const input = UpdateReplayJobSchema.parse(raw),
		operations = parseReplayPlan(input.operations);
	const prior = await repoFor(db).findById(principal.tenantId, id);
	if (
		!prior ||
		prior.payload.createdBy !== principal.actorId ||
		!(await authorize(principal, sourceFor(prior.payload), 'preview'))
	)
		throw new ReplayDebuggerError(404, 'REPLAY_JOB_NOT_FOUND', 'Replay job not found.');
	assertReplayJobIntegrity(prior);
	if (!/^[a-f0-9]{64}$/i.test(encryptionKey)) throw new Error('Invalid preview key.');
	const planDigest = createHmac('sha256', Buffer.from(encryptionKey, 'hex'))
		.update('nrj8n-f08-plan:')
		.update(canonicalReplayJson(operations))
		.digest('hex');
	return await coordinator.execute(
		{
			...principal,
			operation: 'nrj8n.replay.queue-preview',
			idempotencyKey: key,
			request: { id, version: input.version, planDigest },
		},
		async (transaction) => {
			const row = await lockJob(transaction, principal.tenantId, id);
			if (
				row.payload.createdBy !== principal.actorId ||
				!(await authorize(principal, sourceFor(row.payload), 'preview'))
			)
				throw new ReplayDebuggerError(404, 'REPLAY_JOB_NOT_FOUND', 'Replay job not found.');
			if (
				row.version !== input.version ||
				row.status === 'preview_queued' ||
				row.payload.replayAttempts >= row.payload.maxReplayAttempts
			)
				throw new ReplayDebuggerError(
					409,
					'REPLAY_STATE_CONFLICT',
					'Replay preview is pending, stale or attempts exhausted.',
				);
			const planVersion = row.version + 1;
			const data: Omit<ReplayDebuggerPayload, 'cloudEvent'> = {
				...row.payload,
				planVersion,
				planDigest,
				encryptedPlan: sealPreviewPlan(encryptionKey, row.tenantId, id, planVersion, operations),
				deadLetterState: 'preview_queued',
				degradedFallbackUsed: false,
			};
			delete data.previewResult;
			const payload: ReplayDebuggerPayload = { ...data, cloudEvent: event(row.tenantId, data) };
			const updated = await repoFor(transaction).updateWithOptimisticLock({
				tenantId: row.tenantId,
				id,
				expectedVersion: row.version,
				status: 'preview_queued',
				payload,
				auditChecksum: sha256Canonical(payload),
			});
			await new PostgresNrj8nOutbox(transaction).enqueue({
				tenantId: row.tenantId,
				eventKey: `replay-preview:${id}:v${updated.version}`,
				topic: TOPIC,
				payload: { jobId: id, version: updated.version },
			});
			await new PostgresUsageLedgerRepository(transaction).append({
				tenantId: row.tenantId,
				actorId: principal.actorId,
				featureId: FEATURE_CODE,
				entityId: id,
				action: 'queue_preview',
				latencyMs: 0,
			});
			return {
				jobId: id,
				version: updated.version,
				state: updated.status,
				replayAttempts: payload.replayAttempts,
			};
		},
	);
}

type PreviewResult = ReturnType<typeof executeReplayPreview>;
type Lease = { id: string; leaseId: string; jobId: string; version: number };
async function finishPreview(
	coordinator: Nrj8nMutationCoordinator,
	worker: ReplayDebuggerPrincipal,
	lease: Lease,
	result: PreviewResult | null,
	attempted: boolean,
	authorize: ReplayAuthorizer,
) {
	return await coordinator.execute(
		{
			...worker,
			operation: 'nrj8n.replay.preview-outcome',
			idempotencyKey: sha256Canonical({ id: lease.id, leaseId: lease.leaseId }),
			request: { ...lease, attempted, resultDigest: result ? replayDigest(result) : null },
		},
		async (db) => {
			const active = await db.query(
				`SELECT id FROM ${qualifyNrj8nTable(db, 'nrj8n_mutation_outbox')} WHERE tenant_id=$1 AND id=$2 AND lease_id=$3 AND topic=$4
			AND delivered_at IS NULL AND lease_until>clock_timestamp() AND payload_json->>'jobId'=$5 AND (payload_json->>'version')::integer=$6 FOR UPDATE`,
				[worker.tenantId, lease.id, lease.leaseId, TOPIC, lease.jobId, lease.version],
			);
			if (active.rowCount !== 1)
				throw new ReplayDebuggerError(409, 'REPLAY_LEASE_LOST', 'Preview lease expired.');
			const row = await lockJob(db, worker.tenantId, lease.jobId);
			if (row.version !== lease.version || row.status !== 'preview_queued')
				throw new ReplayDebuggerError(409, 'REPLAY_STATE_CONFLICT', 'Preview is stale.');
			const source = sourceFor(row.payload);
			if (!(await authorize(worker, source, 'run')))
				throw new ReplayDebuggerError(
					403,
					'REPLAY_WORKER_FORBIDDEN',
					'Preview worker no longer authorized.',
				);
			const requester = { tenantId: row.tenantId, actorId: row.payload.createdBy };
			const stillAuthorized = await authorize(requester, source, 'preview');
			if (!stillAuthorized && attempted)
				throw new ReplayDebuggerError(
					403,
					'REPLAY_SOURCE_FORBIDDEN',
					'Preview requester no longer authorized.',
				);
			const outbox = new PostgresNrj8nOutbox(db);
			if (!attempted) {
				if (!(await outbox.retry(worker.tenantId, lease.id, lease.leaseId, 5)))
					throw new ReplayDebuggerError(409, 'REPLAY_LEASE_LOST', 'Preview lease expired.');
				return {
					jobId: row.id,
					state: 'preview_queued',
					replayAttempts: row.payload.replayAttempts,
				};
			}
			if (!(await outbox.complete(worker.tenantId, lease.id, lease.leaseId)))
				throw new ReplayDebuggerError(409, 'REPLAY_LEASE_LOST', 'Preview lease expired.');
			const data: Omit<ReplayDebuggerPayload, 'cloudEvent'> = {
				...row.payload,
				replayAttempts: row.payload.replayAttempts + 1,
				deadLetterState: result ? 'previewed' : 'quarantined',
				degradedFallbackUsed: !result,
			};
			if (result) data.previewResult = result;
			const payload: ReplayDebuggerPayload = { ...data, cloudEvent: event(row.tenantId, data) };
			const saved = await repoFor(db).updateWithOptimisticLock({
				tenantId: row.tenantId,
				id: row.id,
				expectedVersion: row.version,
				status: data.deadLetterState,
				payload,
				auditChecksum: sha256Canonical(payload),
			});
			await db.query(
				`INSERT INTO ${qualifyNrj8nTable(db, 'nrj8n_replay_attempts_f08')}(tenant_id,job_id,attempt,plan_digest,status,output_digest) VALUES($1,$2,$3,$4,$5,$6)`,
				[
					row.tenantId,
					row.id,
					payload.replayAttempts,
					payload.planDigest,
					result ? 'verified' : 'failed',
					result?.outputDigest ?? null,
				],
			);
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: row.tenantId,
				actorId: worker.actorId,
				featureId: FEATURE_CODE,
				entityId: row.id,
				action: result ? 'preview_verified' : 'preview_failed',
				latencyMs: 0,
			});
			return { jobId: row.id, state: saved.status, replayAttempts: payload.replayAttempts };
		},
	);
}

/** Executes only deterministic preview, never live workflow side effects. The
 * provider must run actual fixed interpreter under its resource limits. */
export async function dispatchReplayPreview(
	db: SqlQueryExecutor,
	coordinator: Nrj8nMutationCoordinator,
	worker: ReplayDebuggerPrincipal,
	encryptionKey: string,
	authorize: ReplayAuthorizer,
	loadPayload: ReplayPayloadLoader,
	runner?: ReplayPreviewRunner,
) {
	requirePrincipal(worker);
	const claims = await new PostgresNrj8nOutbox(db).claim(worker.tenantId, 1, 60, TOPIC);
	for (const claim of claims) {
		const data = claim.payload;
		if (
			!data ||
			typeof data !== 'object' ||
			Array.isArray(data) ||
			typeof data.jobId !== 'string' ||
			typeof data.version !== 'number'
		)
			throw new ReplayDebuggerError(409, 'INVALID_PREVIEW_INTENT', 'Invalid preview intent.');
		const row = await repoFor(db).findById(worker.tenantId, data.jobId);
		if (
			!row ||
			row.status !== 'preview_queued' ||
			row.version !== data.version ||
			!row.payload.encryptedPlan ||
			row.payload.planVersion !== row.version
		)
			throw new ReplayDebuggerError(409, 'REPLAY_STATE_CONFLICT', 'Preview is stale.');
		assertReplayJobIntegrity(row);
		const source = sourceFor(row.payload),
			requester = { tenantId: row.tenantId, actorId: row.payload.createdBy };
		const controller = new AbortController();
		let timer: ReturnType<typeof setTimeout> | undefined;
		let result: PreviewResult | null = null,
			attempted = false;
		try {
			await Promise.race([
				(async () => {
					if (
						!runner ||
						!(await authorize(requester, source, 'preview')) ||
						!(await authorize(worker, source, 'run')) ||
						controller.signal.aborted
					)
						return;
					const input = await loadPayload({
						tenantId: worker.tenantId,
						workflowId: source.workflowId,
						executionId: source.executionId,
						ref: source.originalPayloadRef,
						digest: source.originalPayloadDigest,
						signal: controller.signal,
					});
					if (
						controller.signal.aborted ||
						Buffer.byteLength(canonicalReplayJson(input), 'utf8') > 64 * 1024 ||
						replayDigest(input) !== source.originalPayloadDigest
					)
						return;
					const encryptedPlan = row.payload.encryptedPlan;
					if (!encryptedPlan) return;
					const plan = openPreviewPlan(
						encryptionKey,
						row.tenantId,
						row.id,
						row.version,
						encryptedPlan,
					);
					const check = createHmac('sha256', Buffer.from(encryptionKey, 'hex'))
						.update('nrj8n-f08-plan:')
						.update(canonicalReplayJson(plan))
						.digest('hex');
					if (check !== row.payload.planDigest) return;
					// Host deterministic result is verification only; an actual runner
					// result is required before marking the preview successful.
					attempted = true;
					const actual = await runner({
						input,
						operations: plan,
						memoryLimitMb: row.payload.sandboxMemoryLimitMb,
						timeoutMs: row.payload.sandboxCpuTimeoutMs,
						signal: controller.signal,
					});
					if (controller.signal.aborted) return;
					const expected = executeReplayPreview(input, plan);
					if (canonicalReplayJson(actual) === canonicalReplayJson(expected)) result = expected;
				})(),
				new Promise<void>((_resolve, reject) => {
					timer = setTimeout(() => {
						controller.abort();
						reject(new Error('Preview deadline exceeded.'));
					}, 10_000);
				}),
			]);
		} catch {
			/* No verified runner result, no simulated success. */
		} finally {
			if (timer !== undefined) clearTimeout(timer);
		}
		return await finishPreview(
			coordinator,
			worker,
			{ id: claim.id, leaseId: claim.leaseId, jobId: row.id, version: row.version },
			result,
			attempted,
			authorize,
		);
	}
	return null;
}
