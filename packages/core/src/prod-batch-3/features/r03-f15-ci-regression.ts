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
import type { PostgresBatch3FeatureRepository } from '../db/batch3-postgres-repository';

export const CI_REGRESSION_EVENT_TYPE =
	'com.kestrel.r03.automated_contract_load_regression_ci_suite.v1' as const;

export const CreateCiSuiteRunSchema = z.object({
	suiteName: z.string().trim().min(1).max(200),
	suiteKind: z.enum(['contract', 'load', 'regression', 'e2e']),
	targetRef: z.string().trim().min(1).max(256),
	totalTests: z.number().int().min(1),
	passedTests: z.number().int().min(0),
	failedTests: z.number().int().min(0),
	skippedTests: z.number().int().min(0).default(0),
	p95LatencyMs: z.number().min(0).default(0),
	maxP95BudgetMs: z.number().min(1).default(250),
});

export type CreateCiSuiteRunInput = z.infer<typeof CreateCiSuiteRunSchema>;

export const UpdateCiSuiteRunSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['passed', 'failed', 'blocked_skipped', 'waived', 'running']),
	notes: z.string().trim().max(2000).optional(),
});

export type UpdateCiSuiteRunInput = z.infer<typeof UpdateCiSuiteRunSchema>;

export interface CiRegressionPrincipal {
	readonly tenantId: string;
	readonly actorId: string;
}

export interface CiRegressionPayload {
	readonly suiteName: string;
	readonly suiteKind: 'contract' | 'load' | 'regression' | 'e2e';
	readonly targetRef: string;
	readonly totalTests: number;
	readonly passedTests: number;
	readonly failedTests: number;
	readonly skippedTests: number;
	readonly p95LatencyMs: number;
	readonly maxP95BudgetMs: number;
	readonly gatePassed: boolean;
	readonly gateFailureReason?: string;
	readonly notes?: string;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export interface CiRegressionCreateResult {
	readonly record: FeatureStateRow<CiRegressionPayload>;
	readonly deduplicated: boolean;
	readonly degradedFallbackUsed: boolean;
}

export type NotifyCiFn = (suiteName: string, passed: boolean) => Promise<void>;

export interface CiRegressionServiceOptions {
	readonly notifyCiFn?: NotifyCiFn;
	readonly circuitBreaker?: SlidingWindowCircuitBreaker;
}

export class CiRegressionError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'CiRegressionError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

export interface CiGateEvaluation {
	readonly gatePassed: boolean;
	readonly gateFailureReason?: string;
	readonly status: 'passed' | 'failed' | 'blocked_skipped';
}

export function evaluateCiGate(input: {
	readonly totalTests: number;
	readonly passedTests: number;
	readonly failedTests: number;
	readonly skippedTests: number;
	readonly p95LatencyMs: number;
	readonly maxP95BudgetMs: number;
}): CiGateEvaluation {
	const gatePassed =
		input.failedTests === 0 &&
		input.skippedTests === 0 &&
		input.passedTests === input.totalTests &&
		input.p95LatencyMs <= input.maxP95BudgetMs;

	if (gatePassed) {
		return {
			gatePassed: true,
			status: 'passed',
		};
	}

	const reasons: string[] = [];
	if (input.failedTests > 0) {
		reasons.push(`${input.failedTests} test(s) failed`);
	}
	if (input.skippedTests > 0) {
		reasons.push(`${input.skippedTests} test(s) skipped`);
	}
	if (input.passedTests !== input.totalTests) {
		reasons.push(`passedTests (${input.passedTests}) !== totalTests (${input.totalTests})`);
	}
	if (input.p95LatencyMs > input.maxP95BudgetMs) {
		reasons.push(
			`p95LatencyMs (${input.p95LatencyMs}) exceeded maxP95BudgetMs (${input.maxP95BudgetMs})`,
		);
	}

	const status: 'failed' | 'blocked_skipped' =
		input.skippedTests > 0 && input.failedTests === 0 ? 'blocked_skipped' : 'failed';

	return {
		gatePassed: false,
		gateFailureReason: reasons.join('; '),
		status,
	};
}

function assertNonEmpty(value: string, code: string, fieldName: string): string {
	const trimmed = value.trim();
	if (trimmed.length === 0) {
		throw new CiRegressionError(400, code, `${fieldName} must be a non-empty string.`);
	}
	return trimmed;
}

function formatZodIssues(issues: readonly z.ZodIssue[]): string {
	return issues
		.map((issue) => {
			const path = issue.path.length > 0 ? `${issue.path.join('.')}: ` : '';
			return `${path}${issue.message}`;
		})
		.join('; ');
}

export class CiRegressionService {
	private readonly repository: PostgresBatch3FeatureRepository<CiRegressionPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly notifyCiFn?: NotifyCiFn;

	constructor(
		repository: PostgresBatch3FeatureRepository<CiRegressionPayload>,
		ledger: PostgresUsageLedgerRepository,
		notifyOrOptions?: NotifyCiFn | CiRegressionServiceOptions,
	) {
		this.repository = repository;
		this.ledger = ledger;
		if (typeof notifyOrOptions === 'function') {
			this.notifyCiFn = notifyOrOptions;
			this.circuitBreaker = new SlidingWindowCircuitBreaker();
		} else {
			this.notifyCiFn = notifyOrOptions?.notifyCiFn;
			this.circuitBreaker = notifyOrOptions?.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		}
	}

	public async create(
		principal: CiRegressionPrincipal,
		idempotencyKey: string,
		rawInput: unknown,
	): Promise<CiRegressionCreateResult> {
		const startedAt = Date.now();
		const tenantId = assertNonEmpty(principal.tenantId, 'INVALID_TENANT', 'tenantId');
		const actorId = assertNonEmpty(principal.actorId, 'INVALID_ACTOR', 'actorId');
		const normalizedKey = assertNonEmpty(
			idempotencyKey,
			'INVALID_IDEMPOTENCY_KEY',
			'idempotencyKey',
		);

		const parsed = CreateCiSuiteRunSchema.safeParse(rawInput);
		if (!parsed.success) {
			throw new CiRegressionError(400, 'VALIDATION_ERROR', formatZodIssues(parsed.error.issues));
		}

		const input = parsed.data;
		const gate = evaluateCiGate(input);

		const notifyResult = await this.circuitBreaker.execute(
			async () => {
				if (this.notifyCiFn) {
					await this.notifyCiFn(input.suiteName, gate.gatePassed);
					return 'notified';
				}
				return 'local-recorded';
			},
			() => 'local-recorded',
		);

		const cloudEvent: CloudEventEnvelope<Record<string, unknown>> = buildCloudEventEnvelope({
			type: CI_REGRESSION_EVENT_TYPE,
			source: '/kestrel/r03-f15/ci-regression',
			subject: `${input.suiteKind}:${input.suiteName}:${input.targetRef}`,
			tenantId,
			data: {
				suiteName: input.suiteName,
				suiteKind: input.suiteKind,
				targetRef: input.targetRef,
				totalTests: input.totalTests,
				passedTests: input.passedTests,
				failedTests: input.failedTests,
				skippedTests: input.skippedTests,
				p95LatencyMs: input.p95LatencyMs,
				maxP95BudgetMs: input.maxP95BudgetMs,
				gatePassed: gate.gatePassed,
				...(gate.gateFailureReason ? { gateFailureReason: gate.gateFailureReason } : {}),
				notificationStatus: notifyResult.result,
				degradedFallbackUsed: notifyResult.degradedFallbackUsed,
			},
		});

		const payload: CiRegressionPayload = {
			suiteName: input.suiteName,
			suiteKind: input.suiteKind,
			targetRef: input.targetRef,
			totalTests: input.totalTests,
			passedTests: input.passedTests,
			failedTests: input.failedTests,
			skippedTests: input.skippedTests,
			p95LatencyMs: input.p95LatencyMs,
			maxP95BudgetMs: input.maxP95BudgetMs,
			gatePassed: gate.gatePassed,
			...(gate.gateFailureReason ? { gateFailureReason: gate.gateFailureReason } : {}),
			cloudEvent,
			degradedFallbackUsed: notifyResult.degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId,
			idempotencyKey: normalizedKey,
			status: gate.status,
			payload,
		});

		const { record, deduplicated } = await this.repository.createIdempotent({
			tenantId,
			idempotencyKey: normalizedKey,
			status: gate.status,
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId,
			actorId,
			featureId: 'R03-F15',
			entityId: record.id,
			action: deduplicated ? 'ci_run_deduplicated' : 'ci_run_created',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});

		return {
			record,
			deduplicated,
			degradedFallbackUsed: notifyResult.degradedFallbackUsed,
		};
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<CiRegressionPayload>[]> {
		const validTenantId = assertNonEmpty(tenantId, 'INVALID_TENANT', 'tenantId');
		return this.repository.listByTenant(validTenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<CiRegressionPayload>> {
		const validTenantId = assertNonEmpty(tenantId, 'INVALID_TENANT', 'tenantId');
		const validId = assertNonEmpty(id, 'INVALID_ID', 'id');
		const record = await this.repository.findById(validTenantId, validId);
		if (!record) {
			throw new CiRegressionError(404, 'CI_RUN_NOT_FOUND', `CI suite run ${validId} not found.`);
		}
		return record;
	}

	public async update(
		principal: CiRegressionPrincipal,
		id: string,
		rawInput: unknown,
	): Promise<FeatureStateRow<CiRegressionPayload>> {
		const startedAt = Date.now();
		const tenantId = assertNonEmpty(principal.tenantId, 'INVALID_TENANT', 'tenantId');
		const actorId = assertNonEmpty(principal.actorId, 'INVALID_ACTOR', 'actorId');
		const validId = assertNonEmpty(id, 'INVALID_ID', 'id');

		const parsed = UpdateCiSuiteRunSchema.safeParse(rawInput);
		if (!parsed.success) {
			throw new CiRegressionError(400, 'VALIDATION_ERROR', formatZodIssues(parsed.error.issues));
		}

		const existing = await this.repository.findById(tenantId, validId);
		if (!existing) {
			throw new CiRegressionError(404, 'CI_RUN_NOT_FOUND', `CI suite run ${validId} not found.`);
		}

		const input = parsed.data;
		const updatedCloudEvent: CloudEventEnvelope<Record<string, unknown>> = buildCloudEventEnvelope({
			type: CI_REGRESSION_EVENT_TYPE,
			source: '/kestrel/r03-f15/ci-regression',
			subject: `${existing.payload.suiteKind}:${existing.payload.suiteName}:${existing.payload.targetRef}`,
			tenantId,
			data: {
				runId: validId,
				suiteName: existing.payload.suiteName,
				suiteKind: existing.payload.suiteKind,
				targetRef: existing.payload.targetRef,
				previousStatus: existing.status,
				status: input.status,
				gatePassed: existing.payload.gatePassed,
				...(input.notes !== undefined ? { notes: input.notes } : {}),
			},
		});

		const updatedPayload: CiRegressionPayload = {
			...existing.payload,
			...(input.notes !== undefined ? { notes: input.notes } : {}),
			cloudEvent: updatedCloudEvent,
		};

		const auditChecksum = sha256Canonical({
			tenantId,
			id: validId,
			expectedVersion: input.version,
			status: input.status,
			payload: updatedPayload,
		});

		let updated: FeatureStateRow<CiRegressionPayload>;
		try {
			updated = await this.repository.updateWithOptimisticLock({
				tenantId,
				id: validId,
				expectedVersion: input.version,
				status: input.status,
				payload: updatedPayload,
				auditChecksum,
			});
		} catch (error: unknown) {
			if (error instanceof Error && error.name === 'OptimisticLockError') {
				throw new CiRegressionError(409, 'OPTIMISTIC_LOCK_CONFLICT', error.message);
			}
			throw error;
		}

		await this.ledger.append({
			tenantId,
			actorId,
			featureId: 'R03-F15',
			entityId: updated.id,
			action: 'ci_run_updated',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});

		return updated;
	}

	public async remove(
		principal: CiRegressionPrincipal,
		id: string,
	): Promise<{ readonly deleted: true; readonly id: string }> {
		const startedAt = Date.now();
		const tenantId = assertNonEmpty(principal.tenantId, 'INVALID_TENANT', 'tenantId');
		const actorId = assertNonEmpty(principal.actorId, 'INVALID_ACTOR', 'actorId');
		const validId = assertNonEmpty(id, 'INVALID_ID', 'id');

		const deleted = await this.repository.deleteById(tenantId, validId);
		if (!deleted) {
			throw new CiRegressionError(404, 'CI_RUN_NOT_FOUND', `CI suite run ${validId} not found.`);
		}

		await this.ledger.append({
			tenantId,
			actorId,
			featureId: 'R03-F15',
			entityId: validId,
			action: 'ci_run_deleted',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});

		return {
			deleted: true,
			id: validId,
		};
	}
}
