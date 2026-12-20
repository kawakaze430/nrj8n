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

export const R03_F13_FEATURE_ID = 'R03-F13' as const;
export const R03_F13_EVENT_TYPE =
	'com.kestrel.r03.r03_cloudevents_durable_workflow_bridge.v1' as const;

export const CreateBridgeRuleSchema = z.object({
	sourceEventType: z.string().trim().min(1).max(255),
	targetWorkflowId: z.string().trim().min(1).max(255),
	filterExpression: z.string().trim().min(1).max(1024).optional(),
	maxRetries: z.number().int().min(0).max(20).default(3),
	deadLetterEnabled: z.boolean().default(true),
});

export type CreateBridgeRuleInput = z.infer<typeof CreateBridgeRuleSchema>;

export const BridgeRuleStatusSchema = z.enum(['active', 'paused', 'draining', 'degraded']);

export type BridgeRuleStatus = z.infer<typeof BridgeRuleStatusSchema>;

export const UpdateBridgeRuleSchema = z.object({
	version: z.number().int().min(1),
	status: BridgeRuleStatusSchema,
	maxRetries: z.number().int().min(0).max(20).optional(),
});

export type UpdateBridgeRuleInput = z.infer<typeof UpdateBridgeRuleSchema>;

export interface BridgePrincipal {
	tenantId: string;
	actorId: string;
}

export interface CloudEventsBridgePayload {
	sourceEventType: string;
	targetWorkflowId: string;
	filterExpression?: string;
	maxRetries: number;
	deadLetterEnabled: boolean;
	dispatchedCount: number;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	degradedFallbackUsed: boolean;
}

export interface CreateBridgeRuleResult {
	record: FeatureStateRow<CloudEventsBridgePayload>;
	deduplicated: boolean;
	degradedFallbackUsed: boolean;
}

export interface RemoveBridgeRuleResult {
	deleted: boolean;
	id: string;
}

export interface CloudEventsBridgeServiceOptions {
	circuitBreaker?: SlidingWindowCircuitBreaker;
	dispatchBridgeFn?: (sourceEventType: string, targetWorkflowId: string) => Promise<void>;
}

export class CloudEventsBridgeError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'CloudEventsBridgeError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

function assertNonEmptyString(value: string, fieldName: string, code: string): string {
	const trimmed = value.trim();
	if (trimmed.length === 0) {
		throw new CloudEventsBridgeError(400, code, `${fieldName} must be a non-empty string.`);
	}
	return trimmed;
}

function validatePrincipal(principal: BridgePrincipal): BridgePrincipal {
	return {
		tenantId: assertNonEmptyString(principal.tenantId, 'tenantId', 'INVALID_TENANT_ID'),
		actorId: assertNonEmptyString(principal.actorId, 'actorId', 'INVALID_ACTOR_ID'),
	};
}

export class CloudEventsBridgeService {
	private readonly repository: PostgresBatch3FeatureRepository<CloudEventsBridgePayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly dispatchBridgeFn?: (
		sourceEventType: string,
		targetWorkflowId: string,
	) => Promise<void>;

	constructor(
		repository: PostgresBatch3FeatureRepository<CloudEventsBridgePayload>,
		ledger: PostgresUsageLedgerRepository,
		options?: CloudEventsBridgeServiceOptions,
	) {
		this.repository = repository;
		this.ledger = ledger;
		this.circuitBreaker = options?.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.dispatchBridgeFn = options?.dispatchBridgeFn;
	}

	public async create(
		principal: BridgePrincipal,
		idempotencyKey: string,
		rawInput: unknown,
	): Promise<CreateBridgeRuleResult> {
		const validatedPrincipal = validatePrincipal(principal);
		const normalizedKey = assertNonEmptyString(
			idempotencyKey,
			'idempotencyKey',
			'INVALID_IDEMPOTENCY_KEY',
		);

		const parsedResult = CreateBridgeRuleSchema.safeParse(rawInput);
		if (!parsedResult.success) {
			throw new CloudEventsBridgeError(
				400,
				'VALIDATION_ERROR',
				parsedResult.error.issues.map((issue) => issue.message).join('; '),
			);
		}
		const input = parsedResult.data;
		const startedAt = Date.now();

		const existing = await this.repository.findByIdempotencyKey(
			validatedPrincipal.tenantId,
			normalizedKey,
		);
		if (existing) {
			await this.ledger.append({
				tenantId: validatedPrincipal.tenantId,
				actorId: validatedPrincipal.actorId,
				featureId: R03_F13_FEATURE_ID,
				entityId: existing.id,
				action: 'create_deduplicated',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
			return {
				record: existing,
				deduplicated: true,
				degradedFallbackUsed: existing.payload.degradedFallbackUsed,
			};
		}

		const dispatchExecution = await this.circuitBreaker.execute(
			async () => {
				if (this.dispatchBridgeFn) {
					await this.dispatchBridgeFn(input.sourceEventType, input.targetWorkflowId);
					return 'dispatched';
				}
				return 'registered';
			},
			() => 'queued-local',
		);

		const status: BridgeRuleStatus = dispatchExecution.degradedFallbackUsed ? 'degraded' : 'active';
		const dispatchedCount = dispatchExecution.result === 'dispatched' ? 1 : 0;

		const cloudEvent: CloudEventEnvelope<Record<string, unknown>> = buildCloudEventEnvelope({
			type: R03_F13_EVENT_TYPE,
			source: '/kestrel/r03/cloudevents-bridge',
			subject: `${input.sourceEventType}->${input.targetWorkflowId}`,
			tenantId: validatedPrincipal.tenantId,
			data: {
				sourceEventType: input.sourceEventType,
				targetWorkflowId: input.targetWorkflowId,
				filterExpression: input.filterExpression ?? null,
				maxRetries: input.maxRetries,
				deadLetterEnabled: input.deadLetterEnabled,
				dispatchedCount,
				dispatchOutcome: dispatchExecution.result,
				degradedFallbackUsed: dispatchExecution.degradedFallbackUsed,
			},
		});

		const payload: CloudEventsBridgePayload = {
			sourceEventType: input.sourceEventType,
			targetWorkflowId: input.targetWorkflowId,
			...(input.filterExpression !== undefined ? { filterExpression: input.filterExpression } : {}),
			maxRetries: input.maxRetries,
			deadLetterEnabled: input.deadLetterEnabled,
			dispatchedCount,
			cloudEvent,
			degradedFallbackUsed: dispatchExecution.degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: validatedPrincipal.tenantId,
			idempotencyKey: normalizedKey,
			status,
			payload,
		});

		const created = await this.repository.createIdempotent({
			tenantId: validatedPrincipal.tenantId,
			idempotencyKey: normalizedKey,
			status,
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: validatedPrincipal.tenantId,
			actorId: validatedPrincipal.actorId,
			featureId: R03_F13_FEATURE_ID,
			entityId: created.record.id,
			action: created.deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});

		return {
			record: created.record,
			deduplicated: created.deduplicated,
			degradedFallbackUsed: dispatchExecution.degradedFallbackUsed,
		};
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<CloudEventsBridgePayload>[]> {
		const normalizedTenantId = assertNonEmptyString(tenantId, 'tenantId', 'INVALID_TENANT_ID');
		return this.repository.listByTenant(normalizedTenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<CloudEventsBridgePayload>> {
		const normalizedTenantId = assertNonEmptyString(tenantId, 'tenantId', 'INVALID_TENANT_ID');
		const normalizedId = assertNonEmptyString(id, 'id', 'INVALID_ID');
		const record = await this.repository.findById(normalizedTenantId, normalizedId);
		if (!record) {
			throw new CloudEventsBridgeError(
				404,
				'BRIDGE_RULE_NOT_FOUND',
				`CloudEvents bridge rule not found: ${normalizedId}`,
			);
		}
		return record;
	}

	public async update(
		principal: BridgePrincipal,
		id: string,
		rawInput: unknown,
	): Promise<FeatureStateRow<CloudEventsBridgePayload>> {
		const validatedPrincipal = validatePrincipal(principal);
		const normalizedId = assertNonEmptyString(id, 'id', 'INVALID_ID');

		const parsedResult = UpdateBridgeRuleSchema.safeParse(rawInput);
		if (!parsedResult.success) {
			throw new CloudEventsBridgeError(
				400,
				'VALIDATION_ERROR',
				parsedResult.error.issues.map((issue) => issue.message).join('; '),
			);
		}
		const input = parsedResult.data;
		const startedAt = Date.now();

		const existing = await this.repository.findById(validatedPrincipal.tenantId, normalizedId);
		if (!existing) {
			throw new CloudEventsBridgeError(
				404,
				'BRIDGE_RULE_NOT_FOUND',
				`CloudEvents bridge rule not found: ${normalizedId}`,
			);
		}

		const nextMaxRetries = input.maxRetries ?? existing.payload.maxRetries;
		const updatedCloudEvent: CloudEventEnvelope<Record<string, unknown>> = buildCloudEventEnvelope({
			type: R03_F13_EVENT_TYPE,
			source: '/kestrel/r03/cloudevents-bridge',
			subject: normalizedId,
			tenantId: validatedPrincipal.tenantId,
			data: {
				id: normalizedId,
				sourceEventType: existing.payload.sourceEventType,
				targetWorkflowId: existing.payload.targetWorkflowId,
				filterExpression: existing.payload.filterExpression ?? null,
				status: input.status,
				maxRetries: nextMaxRetries,
				deadLetterEnabled: existing.payload.deadLetterEnabled,
				dispatchedCount: existing.payload.dispatchedCount,
				degradedFallbackUsed: existing.payload.degradedFallbackUsed,
				version: input.version + 1,
			},
		});

		const updatedPayload: CloudEventsBridgePayload = {
			...existing.payload,
			maxRetries: nextMaxRetries,
			cloudEvent: updatedCloudEvent,
		};

		const auditChecksum = sha256Canonical({
			tenantId: validatedPrincipal.tenantId,
			id: normalizedId,
			expectedVersion: input.version,
			status: input.status,
			payload: updatedPayload,
		});

		let updated: FeatureStateRow<CloudEventsBridgePayload>;
		try {
			updated = await this.repository.updateWithOptimisticLock({
				tenantId: validatedPrincipal.tenantId,
				id: normalizedId,
				expectedVersion: input.version,
				status: input.status,
				payload: updatedPayload,
				auditChecksum,
			});
		} catch (error: unknown) {
			if (error instanceof Error && error.name === 'OptimisticLockError') {
				throw new CloudEventsBridgeError(409, 'VERSION_CONFLICT', error.message);
			}
			throw error;
		}

		await this.ledger.append({
			tenantId: validatedPrincipal.tenantId,
			actorId: validatedPrincipal.actorId,
			featureId: R03_F13_FEATURE_ID,
			entityId: updated.id,
			action: 'update',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});

		return updated;
	}

	public async remove(principal: BridgePrincipal, id: string): Promise<RemoveBridgeRuleResult> {
		const validatedPrincipal = validatePrincipal(principal);
		const normalizedId = assertNonEmptyString(id, 'id', 'INVALID_ID');
		const startedAt = Date.now();

		const deleted = await this.repository.deleteById(validatedPrincipal.tenantId, normalizedId);
		if (!deleted) {
			throw new CloudEventsBridgeError(
				404,
				'BRIDGE_RULE_NOT_FOUND',
				`CloudEvents bridge rule not found: ${normalizedId}`,
			);
		}

		await this.ledger.append({
			tenantId: validatedPrincipal.tenantId,
			actorId: validatedPrincipal.actorId,
			featureId: R03_F13_FEATURE_ID,
			entityId: normalizedId,
			action: 'remove',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});

		return {
			deleted: true,
			id: normalizedId,
		};
	}
}
