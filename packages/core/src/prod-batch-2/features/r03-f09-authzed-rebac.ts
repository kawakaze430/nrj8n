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

const FEATURE_CODE = 'R03-F09';
const REBAC_CLOUD_EVENT_TYPE = 'com.kestrel.r03.r22_authzed_rebac_tenant_isolation.v1';
const REBAC_CLOUD_EVENT_SOURCE = '/kestrel/r03/r22-authzed-rebac';
const ZED_TOKEN_HEX_LENGTH = 32;

export const CreateRebacPolicySchema = z.object({
	resourceType: z.string().trim().min(1),
	resourceId: z.string().trim().min(1),
	relation: z.string().trim().min(1),
	subjectId: z.string().trim().min(1),
	effect: z.enum(['allow', 'deny']).default('allow'),
	zedToken: z.string().trim().min(1).optional(),
	writeOperation: z.boolean().default(false),
});

export const UpdateRebacPolicySchema = z.object({
	version: z.number().int().min(1),
	effect: z.enum(['allow', 'deny']),
	relation: z.string().trim().min(1).optional(),
	zedToken: z.string().trim().min(1).optional(),
});

export type CreateRebacPolicyInput = z.input<typeof CreateRebacPolicySchema>;
export type UpdateRebacPolicyInput = z.input<typeof UpdateRebacPolicySchema>;
export type RebacPolicyEffect = 'allow' | 'deny';
export type RebacEvaluatedDecision = 'ALLOW' | 'DENY';

export interface RebacPolicyPayload {
	resourceType: string;
	resourceId: string;
	relation: string;
	subjectId: string;
	effect: RebacPolicyEffect;
	zedToken: string;
	writeOperation: boolean;
	evaluatedDecision: RebacEvaluatedDecision;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	degradedFallbackUsed: boolean;
}

export interface RebacPrincipal {
	tenantId: string;
	actorId: string;
}

export interface RemoteRebacCheckInput {
	resourceType: string;
	resourceId: string;
	relation: string;
	subjectId: string;
	zedToken?: string;
}

export type RemoteRebacCheckFn = (input: RemoteRebacCheckInput) => Promise<boolean>;

export interface AuthzedRebacServiceOptions {
	repo: PostgresBatch2FeatureRepository<RebacPolicyPayload>;
	ledger: PostgresUsageLedgerRepository;
	circuitBreaker?: SlidingWindowCircuitBreaker;
	remoteCheckFn?: RemoteRebacCheckFn;
}

export class RebacPolicyError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(message: string, statusCode = 400, code = 'REBAC_POLICY_ERROR') {
		super(message);
		this.name = 'RebacPolicyError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

function assertNonEmptyString(value: string, fieldName: string, code: string): string {
	const trimmed = value.trim();
	if (trimmed.length === 0) {
		throw new RebacPolicyError(`${fieldName} is required.`, 400, code);
	}
	return trimmed;
}

function deriveDeterministicZedToken(seed: Record<string, unknown>): string {
	return sha256Canonical(seed).slice(0, ZED_TOKEN_HEX_LENGTH);
}

function effectToDecision(effect: RebacPolicyEffect): RebacEvaluatedDecision {
	return effect === 'allow' ? 'ALLOW' : 'DENY';
}

export class AuthzedRebacService {
	private readonly repo: PostgresBatch2FeatureRepository<RebacPolicyPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly remoteCheckFn?: RemoteRebacCheckFn;

	constructor(options: AuthzedRebacServiceOptions) {
		this.repo = options.repo;
		this.ledger = options.ledger;
		this.circuitBreaker = options.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.remoteCheckFn = options.remoteCheckFn;
	}

	private async evaluateDecision(params: {
		resourceType: string;
		resourceId: string;
		relation: string;
		subjectId: string;
		effect: RebacPolicyEffect;
		zedToken: string;
		writeOperation: boolean;
	}): Promise<{ evaluatedDecision: RebacEvaluatedDecision; degradedFallbackUsed: boolean }> {
		if (!this.remoteCheckFn) {
			return {
				evaluatedDecision: effectToDecision(params.effect),
				degradedFallbackUsed: false,
			};
		}

		const remoteCheck = this.remoteCheckFn;
		try {
			const cb = await this.circuitBreaker.execute(
				() =>
					remoteCheck({
						resourceType: params.resourceType,
						resourceId: params.resourceId,
						relation: params.relation,
						subjectId: params.subjectId,
						zedToken: params.zedToken,
					}),
				() => (params.writeOperation ? false : params.effect === 'allow'),
			);
			const evaluatedDecision: RebacEvaluatedDecision =
				cb.result && params.effect === 'allow' ? 'ALLOW' : 'DENY';
			return {
				evaluatedDecision,
				degradedFallbackUsed: cb.degradedFallbackUsed,
			};
		} catch {
			// [SES-1] Fail-closed on write operations when remote ReBAC check fails;
			// fallback to explicit policy record effect on read operations.
			const evaluatedDecision: RebacEvaluatedDecision = params.writeOperation
				? 'DENY'
				: effectToDecision(params.effect);
			return {
				evaluatedDecision,
				degradedFallbackUsed: true,
			};
		}
	}

	public async create(
		principal: RebacPrincipal,
		idempotencyKey: string,
		input: unknown,
	): Promise<{ record: FeatureStateRow<RebacPolicyPayload>; deduplicated: boolean }> {
		const tenantId = assertNonEmptyString(principal.tenantId, 'Tenant ID', 'INVALID_TENANT_ID');
		const actorId = assertNonEmptyString(principal.actorId, 'Actor ID', 'INVALID_ACTOR_ID');
		const normalizedKey = assertNonEmptyString(
			idempotencyKey,
			'Idempotency key',
			'INVALID_IDEMPOTENCY_KEY',
		);

		const parsedResult = CreateRebacPolicySchema.safeParse(input);
		if (!parsedResult.success) {
			const summary = parsedResult.error.issues
				.map((issue) => `${issue.path.join('.') || 'input'}: ${issue.message}`)
				.join('; ');
			throw new RebacPolicyError(
				`Invalid ReBAC policy create payload: ${summary}`,
				400,
				'VALIDATION_ERROR',
			);
		}
		const parsed = parsedResult.data;

		const zedToken =
			parsed.zedToken ??
			deriveDeterministicZedToken({
				tenantId,
				idempotencyKey: normalizedKey,
				resourceType: parsed.resourceType,
				resourceId: parsed.resourceId,
				relation: parsed.relation,
				subjectId: parsed.subjectId,
				effect: parsed.effect,
				writeOperation: parsed.writeOperation,
			});

		const { evaluatedDecision, degradedFallbackUsed } = await this.evaluateDecision({
			resourceType: parsed.resourceType,
			resourceId: parsed.resourceId,
			relation: parsed.relation,
			subjectId: parsed.subjectId,
			effect: parsed.effect,
			zedToken,
			writeOperation: parsed.writeOperation,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: REBAC_CLOUD_EVENT_TYPE,
			source: REBAC_CLOUD_EVENT_SOURCE,
			tenantId,
			subject: `${parsed.resourceType}:${parsed.resourceId}`,
			data: {
				tenantId,
				actorId,
				resourceType: parsed.resourceType,
				resourceId: parsed.resourceId,
				relation: parsed.relation,
				subjectId: parsed.subjectId,
				effect: parsed.effect,
				zedToken,
				writeOperation: parsed.writeOperation,
				evaluatedDecision,
				degradedFallbackUsed,
			},
		});

		const payload: RebacPolicyPayload = {
			resourceType: parsed.resourceType,
			resourceId: parsed.resourceId,
			relation: parsed.relation,
			subjectId: parsed.subjectId,
			effect: parsed.effect,
			zedToken,
			writeOperation: parsed.writeOperation,
			evaluatedDecision,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId,
			idempotencyKey: normalizedKey,
			payload,
		});

		const status = evaluatedDecision === 'ALLOW' ? 'ACTIVE' : 'DENIED';
		const created = await this.repo.createIdempotent({
			tenantId,
			idempotencyKey: normalizedKey,
			status,
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId,
			actorId,
			featureId: FEATURE_CODE,
			entityId: created.record.id,
			action: created.deduplicated ? 'rebac.policy.create.deduplicated' : 'rebac.policy.create',
			latencyMs: 0,
		});

		return created;
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<RebacPolicyPayload>[]> {
		const normalizedTenantId = assertNonEmptyString(tenantId, 'Tenant ID', 'INVALID_TENANT_ID');
		return this.repo.listByTenant(normalizedTenantId, limit, offset);
	}

	public async getById(tenantId: string, id: string): Promise<FeatureStateRow<RebacPolicyPayload>> {
		const normalizedTenantId = assertNonEmptyString(tenantId, 'Tenant ID', 'INVALID_TENANT_ID');
		const normalizedId = assertNonEmptyString(id, 'Policy ID', 'INVALID_POLICY_ID');

		const record = await this.repo.findById(normalizedTenantId, normalizedId);
		if (!record) {
			throw new RebacPolicyError(`ReBAC policy ${normalizedId} not found.`, 404, 'NOT_FOUND');
		}
		return record;
	}

	public async update(
		principal: RebacPrincipal,
		id: string,
		input: unknown,
	): Promise<FeatureStateRow<RebacPolicyPayload>> {
		const tenantId = assertNonEmptyString(principal.tenantId, 'Tenant ID', 'INVALID_TENANT_ID');
		const actorId = assertNonEmptyString(principal.actorId, 'Actor ID', 'INVALID_ACTOR_ID');
		const normalizedId = assertNonEmptyString(id, 'Policy ID', 'INVALID_POLICY_ID');

		const parsedResult = UpdateRebacPolicySchema.safeParse(input);
		if (!parsedResult.success) {
			const summary = parsedResult.error.issues
				.map((issue) => `${issue.path.join('.') || 'input'}: ${issue.message}`)
				.join('; ');
			throw new RebacPolicyError(
				`Invalid ReBAC policy update payload: ${summary}`,
				400,
				'VALIDATION_ERROR',
			);
		}
		const parsed = parsedResult.data;

		const existing = await this.repo.findById(tenantId, normalizedId);
		if (!existing) {
			throw new RebacPolicyError(`ReBAC policy ${normalizedId} not found.`, 404, 'NOT_FOUND');
		}

		const nextRelation = parsed.relation ?? existing.payload.relation;
		const nextZedToken =
			parsed.zedToken ??
			deriveDeterministicZedToken({
				tenantId,
				policyId: normalizedId,
				version: parsed.version + 1,
				resourceType: existing.payload.resourceType,
				resourceId: existing.payload.resourceId,
				relation: nextRelation,
				subjectId: existing.payload.subjectId,
				effect: parsed.effect,
			});

		const { evaluatedDecision, degradedFallbackUsed } = await this.evaluateDecision({
			resourceType: existing.payload.resourceType,
			resourceId: existing.payload.resourceId,
			relation: nextRelation,
			subjectId: existing.payload.subjectId,
			effect: parsed.effect,
			zedToken: nextZedToken,
			writeOperation: existing.payload.writeOperation,
		});

		const cloudEvent = buildCloudEventEnvelope({
			type: REBAC_CLOUD_EVENT_TYPE,
			source: REBAC_CLOUD_EVENT_SOURCE,
			tenantId,
			subject: `${existing.payload.resourceType}:${existing.payload.resourceId}`,
			data: {
				tenantId,
				actorId,
				policyId: normalizedId,
				version: parsed.version + 1,
				resourceType: existing.payload.resourceType,
				resourceId: existing.payload.resourceId,
				relation: nextRelation,
				subjectId: existing.payload.subjectId,
				effect: parsed.effect,
				zedToken: nextZedToken,
				writeOperation: existing.payload.writeOperation,
				evaluatedDecision,
				degradedFallbackUsed,
			},
		});

		const updatedPayload: RebacPolicyPayload = {
			resourceType: existing.payload.resourceType,
			resourceId: existing.payload.resourceId,
			relation: nextRelation,
			subjectId: existing.payload.subjectId,
			effect: parsed.effect,
			zedToken: nextZedToken,
			writeOperation: existing.payload.writeOperation,
			evaluatedDecision,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId,
			policyId: normalizedId,
			expectedVersion: parsed.version,
			payload: updatedPayload,
		});

		const status = evaluatedDecision === 'ALLOW' ? 'ACTIVE' : 'DENIED';

		let updated: FeatureStateRow<RebacPolicyPayload>;
		try {
			updated = await this.repo.updateWithOptimisticLock({
				tenantId,
				id: normalizedId,
				expectedVersion: parsed.version,
				status,
				payload: updatedPayload,
				auditChecksum,
			});
		} catch (error: unknown) {
			if (error instanceof Error && error.name === 'OptimisticLockError') {
				throw new RebacPolicyError(error.message, 409, 'VERSION_CONFLICT');
			}
			throw error;
		}

		await this.ledger.append({
			tenantId,
			actorId,
			featureId: FEATURE_CODE,
			entityId: updated.id,
			action: 'rebac.policy.update',
			latencyMs: 0,
		});

		return updated;
	}

	public async remove(
		principal: RebacPrincipal,
		id: string,
	): Promise<{ deleted: true; id: string }> {
		const tenantId = assertNonEmptyString(principal.tenantId, 'Tenant ID', 'INVALID_TENANT_ID');
		const actorId = assertNonEmptyString(principal.actorId, 'Actor ID', 'INVALID_ACTOR_ID');
		const normalizedId = assertNonEmptyString(id, 'Policy ID', 'INVALID_POLICY_ID');

		const deleted = await this.repo.deleteById(tenantId, normalizedId);
		if (!deleted) {
			throw new RebacPolicyError(`ReBAC policy ${normalizedId} not found.`, 404, 'NOT_FOUND');
		}

		await this.ledger.append({
			tenantId,
			actorId,
			featureId: FEATURE_CODE,
			entityId: id,
			action: 'rebac.policy.delete',
			latencyMs: 0,
		});

		return { deleted: true, id: normalizedId };
	}
}
