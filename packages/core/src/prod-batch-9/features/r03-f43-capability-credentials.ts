import { createHmac, timingSafeEqual } from 'node:crypto';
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
import type { PostgresBatch9FeatureRepository } from '../db/batch9-postgres-repository';

export const CAPABILITY_CREDENTIALS_EVENT_TYPE =
	'com.kestrel.r03.zero_trust_per_step_capability_scoped_credentials.v1';

const MAX_ZERO_TRUST_TTL_SECONDS = 300;

const ALLOWED_CAPABILITY_SCOPES = new Set<string>([
	'gmail:draft_only',
	'stripe:read_only',
	'slack:post_alert',
	'crm:read_contact',
	's3:put_artifact',
]);

export class CapabilityCredentialError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CapabilityCredentialError';
	}
}

export const CreateCapabilityGrantSchema = z.object({
	workflowId: z.string().min(3).max(128),
	stepId: z.string().min(1).max(64),
	requestedScopes: z.array(z.string().min(3).max(64)).min(1).max(12),
	ttlSeconds: z.number().int().min(10).max(3600).default(120),
	vaultKeyId: z.string().min(3).max(128),
});

export const UpdateCapabilityGrantSchema = z.object({
	version: z.number().int().min(1),
	grantStatus: z.enum(['active', 'revoked', 'expired']),
});

export type CreateCapabilityGrantInput = z.infer<typeof CreateCapabilityGrantSchema>;
export type UpdateCapabilityGrantInput = z.infer<typeof UpdateCapabilityGrantSchema>;

export interface CapabilityGrantPayload {
	workflowId: string;
	stepId: string;
	grantedScopes: readonly string[];
	ttlSeconds: number;
	vaultKeyId: string;
	grantStatus: 'active' | 'revoked' | 'expired' | 'fail-closed-denied';
	capabilityToken: string | null;
	tokenDigestSha256: string | null;
	expiresAt: string;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type BrokerVerifyFn = (params: {
	tenantId: string;
	stepId: string;
	scopes: readonly string[];
}) => Promise<{ allowed: boolean }>;

function canonicalScopePayload(
	tenantId: string,
	workflowId: string,
	stepId: string,
	scopes: readonly string[],
): string {
	const sortedScopes = Array.from(new Set(scopes)).sort().join(',');
	return `${tenantId}|${workflowId}|${stepId}|${sortedScopes}`;
}

export function signStepCapabilityToken(
	tenantId: string,
	workflowId: string,
	stepId: string,
	scopes: readonly string[],
	signingSecret: string,
): string {
	const message = canonicalScopePayload(tenantId, workflowId, stepId, scopes);
	return createHmac('sha256', signingSecret).update(message, 'utf8').digest('hex');
}

export function verifyStepCapabilityToken(
	tenantId: string,
	workflowId: string,
	stepId: string,
	scopes: readonly string[],
	providedToken: string,
	signingSecret: string,
): boolean {
	const expectedHex = signStepCapabilityToken(tenantId, workflowId, stepId, scopes, signingSecret);
	const expectedBuf = Buffer.from(expectedHex, 'utf8');
	const providedBuf = Buffer.from(providedToken, 'utf8');
	if (expectedBuf.length !== providedBuf.length) {
		return false;
	}
	return timingSafeEqual(expectedBuf, providedBuf);
}

export class CapabilityCredentialService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch9FeatureRepository<CapabilityGrantPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly brokerVerifyFn?: BrokerVerifyFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateCapabilityGrantInput,
	): Promise<{
		record: FeatureStateRow<CapabilityGrantPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateCapabilityGrantSchema.parse(rawInput);

		if (input.ttlSeconds > MAX_ZERO_TRUST_TTL_SECONDS) {
			throw new CapabilityCredentialError(
				400,
				'TTL_EXCEEDS_ZERO_TRUST_LIMIT',
				`Requested TTL ${input.ttlSeconds}s exceeds the zero-trust limit of ${MAX_ZERO_TRUST_TTL_SECONDS}s.`,
			);
		}

		for (const scope of input.requestedScopes) {
			if (!ALLOWED_CAPABILITY_SCOPES.has(scope)) {
				throw new CapabilityCredentialError(
					403,
					'CROSS_NODE_SCOPE_ESCALATION_DENIED',
					`Scope '${scope}' is outside the allowed per-step capability allowlist.`,
				);
			}
		}

		const grantedScopes = Array.from(new Set(input.requestedScopes)).sort();

		const { result: brokerOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			grantStatus: 'active' | 'fail-closed-denied';
		}>(
			async () => {
				if (this.brokerVerifyFn) {
					const verification = await this.brokerVerifyFn({
						tenantId: principal.tenantId,
						stepId: input.stepId,
						scopes: grantedScopes,
					});
					if (!verification.allowed) {
						return { grantStatus: 'fail-closed-denied' };
					}
				}
				return { grantStatus: 'active' };
			},
			() => ({ grantStatus: 'fail-closed-denied' }),
		);

		const capabilityToken =
			brokerOutcome.grantStatus === 'active'
				? signStepCapabilityToken(
						principal.tenantId,
						input.workflowId,
						input.stepId,
						grantedScopes,
						this.signingSecret,
					)
				: null;

		const tokenDigestSha256 = capabilityToken
			? sha256Canonical({
					tenantId: principal.tenantId,
					workflowId: input.workflowId,
					stepId: input.stepId,
					grantedScopes,
					token: capabilityToken,
				})
			: null;

		const expiresAt = new Date(startedAt + input.ttlSeconds * 1000).toISOString();

		const cloudEvent = buildCloudEventEnvelope({
			type: CAPABILITY_CREDENTIALS_EVENT_TYPE,
			source: '/nrj8n/security/capability-broker',
			subject: `${input.workflowId}:${input.stepId}`,
			tenantId: principal.tenantId,
			data: {
				workflowId: input.workflowId,
				stepId: input.stepId,
				grantedScopes,
				ttlSeconds: input.ttlSeconds,
				grantStatus: brokerOutcome.grantStatus,
				degradedFallbackUsed,
			},
		});

		const payload: CapabilityGrantPayload = {
			workflowId: input.workflowId,
			stepId: input.stepId,
			grantedScopes,
			ttlSeconds: input.ttlSeconds,
			vaultKeyId: input.vaultKeyId,
			grantStatus: brokerOutcome.grantStatus,
			capabilityToken,
			tokenDigestSha256,
			expiresAt,
			degradedFallbackUsed,
			cloudEvent,
		};

		const { row, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			payload,
			createdBy: principal.actorId,
		});

		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (!deduplicated) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F43',
				entityId: row.id,
				action: 'create',
				latencyMs,
			});
		}

		return { record: row, deduplicated, latencyMs };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<CapabilityGrantPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<CapabilityGrantPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateCapabilityGrantInput,
	): Promise<{ record: FeatureStateRow<CapabilityGrantPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateCapabilityGrantSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextPayload: CapabilityGrantPayload = {
			...existing.payload,
			grantStatus: input.grantStatus,
			capabilityToken: input.grantStatus === 'active' ? existing.payload.capabilityToken : null,
			cloudEvent: buildCloudEventEnvelope({
				type: CAPABILITY_CREDENTIALS_EVENT_TYPE,
				source: '/nrj8n/security/capability-broker',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					workflowId: existing.payload.workflowId,
					stepId: existing.payload.stepId,
					grantStatus: input.grantStatus,
				},
			}),
		};

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			payload: nextPayload,
		});
		if (!updated) {
			return null;
		}

		const latencyMs = Math.max(0, Date.now() - startedAt);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F43',
			entityId: updated.id,
			action: 'update',
			latencyMs,
		});

		return { record: updated, latencyMs };
	}

	async delete(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<{ deleted: boolean; latencyMs: number }> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		const latencyMs = Math.max(0, Date.now() - startedAt);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F43',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
