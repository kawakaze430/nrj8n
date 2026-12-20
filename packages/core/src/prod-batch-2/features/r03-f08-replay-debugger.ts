import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch2FeatureRepository } from '../db/batch2-postgres-repository';

const FEATURE_CODE = 'R03-F08';
const CLOUD_EVENT_TYPE = 'com.kestrel.r03.replay_dead_letter_debugger.v1';

export type DeadLetterState = 'quarantined' | 'replaying' | 'resolved' | 'discarded';

export type ReplayJobAction = 'replay' | 'resolve' | 'discard' | 'quarantine';

export const CreateReplayJobSchema = z.object({
	executionId: z.string().min(1),
	failureReason: z.string().min(1).max(500),
	originalPayload: z.record(z.string(), z.unknown()),
	maxReplayAttempts: z.number().int().min(1).max(10).default(3),
	sandboxMemoryLimitMb: z.number().int().min(32).max(1024).default(256),
	sandboxCpuTimeoutMs: z.number().int().min(50).max(30000).default(5000),
});

export type CreateReplayJobInput = z.input<typeof CreateReplayJobSchema>;
export type ParsedCreateReplayJobInput = z.output<typeof CreateReplayJobSchema>;

export const UpdateReplayJobSchema = z.object({
	version: z.number().int().min(1),
	action: z.enum(['replay', 'resolve', 'discard', 'quarantine']),
	patchPayload: z.record(z.string(), z.unknown()).optional(),
});

export type UpdateReplayJobInput = z.input<typeof UpdateReplayJobSchema>;
export type ParsedUpdateReplayJobInput = z.output<typeof UpdateReplayJobSchema>;

export interface ReplayDebuggerPayload {
	executionId: string;
	failureReason: string;
	originalPayloadDigest: string;
	patchPayloadDigest?: string;
	replayAttempts: number;
	maxReplayAttempts: number;
	sandboxMemoryLimitMb: number;
	sandboxCpuTimeoutMs: number;
	deadLetterState: DeadLetterState;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	degradedFallbackUsed: boolean;
}

export interface ReplayDebuggerPrincipal {
	tenantId: string;
	actorId: string;
}

export interface ReplayDebuggerServiceOptions {
	repo: PostgresBatch2FeatureRepository<ReplayDebuggerPayload>;
	ledger: PostgresUsageLedgerRepository;
	circuitBreaker?: SlidingWindowCircuitBreaker;
	isolateReplayFn?: (executionId: string, timeoutMs: number) => Promise<void>;
}

export interface CreateReplayJobResult {
	record: FeatureStateRow<ReplayDebuggerPayload>;
	deduplicated: boolean;
	degradedFallbackUsed: boolean;
}

export class ReplayDebuggerError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message?: string) {
		super(message ?? code);
		this.name = 'ReplayDebuggerError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

function actionToDeadLetterState(action: ReplayJobAction): DeadLetterState {
	switch (action) {
		case 'replay':
			return 'replaying';
		case 'resolve':
			return 'resolved';
		case 'discard':
			return 'discarded';
		case 'quarantine':
			return 'quarantined';
	}
}

export class ReplayDebuggerService {
	private readonly repo: PostgresBatch2FeatureRepository<ReplayDebuggerPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly isolateReplayFn: (executionId: string, timeoutMs: number) => Promise<void>;

	constructor(options: ReplayDebuggerServiceOptions) {
		this.repo = options.repo;
		this.ledger = options.ledger;
		this.circuitBreaker = options.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.isolateReplayFn = options.isolateReplayFn ?? (async () => undefined);
	}

	public async create(
		principal: ReplayDebuggerPrincipal,
		idempotencyKey: string,
		input: CreateReplayJobInput,
	): Promise<CreateReplayJobResult> {
		const normalizedKey = idempotencyKey.trim();
		if (normalizedKey.length === 0) {
			throw new ReplayDebuggerError(
				400,
				'INVALID_IDEMPOTENCY_KEY',
				'Idempotency key must be a non-empty string.',
			);
		}

		const parsedResult = CreateReplayJobSchema.safeParse(input);
		if (!parsedResult.success) {
			throw new ReplayDebuggerError(
				400,
				'INVALID_REPLAY_JOB_INPUT',
				parsedResult.error.issues.map((issue) => issue.message).join('; '),
			);
		}
		const parsed = parsedResult.data;

		const originalPayloadDigest = sha256Canonical(parsed.originalPayload);

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				await this.isolateReplayFn(parsed.executionId, parsed.sandboxCpuTimeoutMs);
				return true;
			},
			() => false,
		);

		const deadLetterState: DeadLetterState = 'quarantined';
		const cloudEvent = buildCloudEventEnvelope({
			type: CLOUD_EVENT_TYPE,
			source: `/kestrel/tenants/${principal.tenantId}/features/r03-f08`,
			tenantId: principal.tenantId,
			subject: parsed.executionId,
			data: {
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				executionId: parsed.executionId,
				originalPayloadDigest,
				maxReplayAttempts: parsed.maxReplayAttempts,
				sandboxMemoryLimitMb: parsed.sandboxMemoryLimitMb,
				sandboxCpuTimeoutMs: parsed.sandboxCpuTimeoutMs,
				deadLetterState,
				degradedFallbackUsed,
			},
		});

		const payload: ReplayDebuggerPayload = {
			executionId: parsed.executionId,
			failureReason: parsed.failureReason,
			originalPayloadDigest,
			replayAttempts: 0,
			maxReplayAttempts: parsed.maxReplayAttempts,
			sandboxMemoryLimitMb: parsed.sandboxMemoryLimitMb,
			sandboxCpuTimeoutMs: parsed.sandboxCpuTimeoutMs,
			deadLetterState,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical(payload);
		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey: normalizedKey,
			status: deadLetterState,
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: FEATURE_CODE,
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: 0,
		});

		return {
			record,
			deduplicated,
			degradedFallbackUsed,
		};
	}

	public async list(
		tenantId: string,
		limit?: number,
		offset?: number,
	): Promise<readonly FeatureStateRow<ReplayDebuggerPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<ReplayDebuggerPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: ReplayDebuggerPrincipal,
		id: string,
		input: UpdateReplayJobInput,
	): Promise<FeatureStateRow<ReplayDebuggerPayload>> {
		const parsedResult = UpdateReplayJobSchema.safeParse(input);
		if (!parsedResult.success) {
			throw new ReplayDebuggerError(
				400,
				'INVALID_REPLAY_UPDATE_INPUT',
				parsedResult.error.issues.map((issue) => issue.message).join('; '),
			);
		}
		const parsed = parsedResult.data;

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new ReplayDebuggerError(
				404,
				'REPLAY_JOB_NOT_FOUND',
				`Replay debugger job '${id}' was not found.`,
			);
		}

		let nextReplayAttempts = existing.payload.replayAttempts;
		let degradedFallbackUsed = existing.payload.degradedFallbackUsed;
		let nextState = actionToDeadLetterState(parsed.action);

		if (parsed.action === 'replay') {
			if (existing.payload.replayAttempts >= existing.payload.maxReplayAttempts) {
				throw new ReplayDebuggerError(
					409,
					'MAX_REPLAY_ATTEMPTS_EXCEEDED',
					`Replay job '${id}' exceeded maximum replay attempts (${existing.payload.maxReplayAttempts}).`,
				);
			}
			nextReplayAttempts = existing.payload.replayAttempts + 1;
			const cb = await this.circuitBreaker.execute(
				async () => {
					await this.isolateReplayFn(
						existing.payload.executionId,
						existing.payload.sandboxCpuTimeoutMs,
					);
					return true;
				},
				() => false,
			);
			degradedFallbackUsed = cb.degradedFallbackUsed;
			if (degradedFallbackUsed) {
				nextState = 'quarantined';
			}
		}

		const patchPayloadDigest =
			parsed.patchPayload !== undefined
				? sha256Canonical(parsed.patchPayload)
				: existing.payload.patchPayloadDigest;

		const cloudEvent = buildCloudEventEnvelope({
			type: CLOUD_EVENT_TYPE,
			source: `/kestrel/tenants/${principal.tenantId}/features/r03-f08`,
			tenantId: principal.tenantId,
			subject: existing.payload.executionId,
			data: {
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				executionId: existing.payload.executionId,
				action: parsed.action,
				replayAttempts: nextReplayAttempts,
				maxReplayAttempts: existing.payload.maxReplayAttempts,
				deadLetterState: nextState,
				degradedFallbackUsed,
				...(patchPayloadDigest !== undefined ? { patchPayloadDigest } : {}),
			},
		});

		const nextPayload: ReplayDebuggerPayload = {
			executionId: existing.payload.executionId,
			failureReason: existing.payload.failureReason,
			originalPayloadDigest: existing.payload.originalPayloadDigest,
			...(patchPayloadDigest !== undefined ? { patchPayloadDigest } : {}),
			replayAttempts: nextReplayAttempts,
			maxReplayAttempts: existing.payload.maxReplayAttempts,
			sandboxMemoryLimitMb: existing.payload.sandboxMemoryLimitMb,
			sandboxCpuTimeoutMs: existing.payload.sandboxCpuTimeoutMs,
			deadLetterState: nextState,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical(nextPayload);
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: parsed.version,
			status: nextState,
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: FEATURE_CODE,
			entityId: updated.id,
			action: `update_${parsed.action}`,
			latencyMs: 0,
		});

		return updated;
	}

	public async remove(principal: ReplayDebuggerPrincipal, id: string): Promise<boolean> {
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: FEATURE_CODE,
				entityId: id,
				action: 'remove',
				latencyMs: 0,
			});
		}
		return deleted;
	}
}
