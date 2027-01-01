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
import type { PostgresBatch8FeatureRepository } from '../db/batch8-postgres-repository';

export const FEDERATED_SHARING_EVENT_TYPE =
	'com.kestrel.r03.cross_org_federated_sharing_data_marketplace.v1';

const SUPPORTED_FEDERATION_CAPABILITIES: ReadonlySet<string> = new Set([
	'catalog:read',
	'dataset:subscribe',
	'workflow:invoke-readonly',
	'schema:negotiate',
	'billing:metered-settlement',
]);

export class FederatedSharingError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'FederatedSharingError';
	}
}

export const CreateFederationLinkSchema = z.object({
	partnerOrgId: z.string().min(3).max(128),
	listingSlug: z
		.string()
		.min(3)
		.max(128)
		.regex(/^[a-z0-9-]+$/),
	offeredCapabilities: z.array(z.string().min(2).max(64)).min(1).max(16),
	handshakeTokenHmac: z.string().min(32).max(128).optional(),
	simulatedNegotiationMs: z.number().min(0).max(1000).default(18),
});

export const UpdateFederationLinkSchema = z.object({
	version: z.number().int().min(1),
	linkStatus: z.enum(['active', 'suspended', 'revoked']).optional(),
	offeredCapabilities: z.array(z.string().min(2).max(64)).min(1).max(16).optional(),
});

export type CreateFederationLinkInput = z.infer<typeof CreateFederationLinkSchema>;
export type UpdateFederationLinkInput = z.infer<typeof UpdateFederationLinkSchema>;

export interface FederationLinkPayload {
	partnerOrgId: string;
	listingSlug: string;
	negotiatedCapabilities: readonly string[];
	linkStatus: 'active' | 'suspended' | 'revoked' | 'cached-readonly';
	handshakeVerified: boolean;
	contractDigestSha256: string;
	negotiationMs: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type NegotiateFederationFn = (params: {
	tenantId: string;
	partnerOrgId: string;
	offeredCapabilities: readonly string[];
}) => Promise<{ negotiationMs: number; acceptedCapabilities: readonly string[] }>;

export function computeFederationHandshakeToken(
	tenantId: string,
	partnerOrgId: string,
	listingSlug: string,
	signingSecret: string,
): string {
	return createHmac('sha256', signingSecret)
		.update(`${tenantId}|${partnerOrgId}|${listingSlug}`, 'utf8')
		.digest('hex');
}

export function verifyFederationHandshakeToken(
	tenantId: string,
	partnerOrgId: string,
	listingSlug: string,
	providedToken: string,
	signingSecret: string,
): boolean {
	const expected = computeFederationHandshakeToken(
		tenantId,
		partnerOrgId,
		listingSlug,
		signingSecret,
	);
	const a = Buffer.from(expected, 'utf8');
	const b = Buffer.from(providedToken, 'utf8');
	if (a.length !== b.length) {
		return false;
	}
	return timingSafeEqual(a, b);
}

export class FederatedSharingService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch8FeatureRepository<FederationLinkPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly signingSecret: string,
		private readonly negotiateFederationFn?: NegotiateFederationFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateFederationLinkInput,
	): Promise<{
		record: FeatureStateRow<FederationLinkPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateFederationLinkSchema.parse(rawInput);

		if (input.partnerOrgId === principal.tenantId) {
			throw new FederatedSharingError(
				400,
				'SELF_FEDERATION_FORBIDDEN',
				'Partner organization must differ from the owning tenant.',
			);
		}

		const intersection = input.offeredCapabilities.filter((cap) =>
			SUPPORTED_FEDERATION_CAPABILITIES.has(cap),
		);
		if (intersection.length === 0) {
			throw new FederatedSharingError(
				400,
				'NO_COMPATIBLE_CAPABILITIES',
				'No offered capabilities match supported federation contract capabilities.',
			);
		}

		let handshakeVerified = true;
		if (input.handshakeTokenHmac !== undefined) {
			handshakeVerified = verifyFederationHandshakeToken(
				principal.tenantId,
				input.partnerOrgId,
				input.listingSlug,
				input.handshakeTokenHmac,
				this.signingSecret,
			);
			if (!handshakeVerified) {
				throw new FederatedSharingError(
					403,
					'INVALID_FEDERATION_HANDSHAKE',
					'Federation HMAC-SHA256 handshake token verification failed.',
				);
			}
		}

		const { result: negOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			negotiationMs: number;
			negotiatedCapabilities: readonly string[];
			linkStatus: 'active' | 'cached-readonly';
		}>(
			async () => {
				if (this.negotiateFederationFn) {
					const res = await this.negotiateFederationFn({
						tenantId: principal.tenantId,
						partnerOrgId: input.partnerOrgId,
						offeredCapabilities: intersection,
					});
					return {
						negotiationMs: res.negotiationMs,
						negotiatedCapabilities: res.acceptedCapabilities,
						linkStatus: 'active',
					};
				}
				return {
					negotiationMs: input.simulatedNegotiationMs,
					negotiatedCapabilities: intersection,
					linkStatus: 'active',
				};
			},
			() => ({
				negotiationMs: 12,
				negotiatedCapabilities: ['catalog:read'],
				linkStatus: 'cached-readonly',
			}),
		);

		const contractDigestSha256 = sha256Canonical({
			tenantId: principal.tenantId,
			partnerOrgId: input.partnerOrgId,
			listingSlug: input.listingSlug,
			negotiatedCapabilities: [...negOutcome.negotiatedCapabilities].sort(),
		});

		const slaTargetMet = negOutcome.negotiationMs < 50;
		const cloudEvent = buildCloudEventEnvelope({
			type: FEDERATED_SHARING_EVENT_TYPE,
			source: '/nrj8n/enterprise/federation',
			subject: `${input.partnerOrgId}/${input.listingSlug}`,
			tenantId: principal.tenantId,
			data: {
				partnerOrgId: input.partnerOrgId,
				listingSlug: input.listingSlug,
				negotiationMs: negOutcome.negotiationMs,
				slaTargetMet,
				degradedFallbackUsed,
			},
		});

		const payload: FederationLinkPayload = {
			partnerOrgId: input.partnerOrgId,
			listingSlug: input.listingSlug,
			negotiatedCapabilities: negOutcome.negotiatedCapabilities,
			linkStatus: negOutcome.linkStatus,
			handshakeVerified,
			contractDigestSha256,
			negotiationMs: negOutcome.negotiationMs,
			slaTargetMet,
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
				featureId: 'R03-F37',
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
	): Promise<ReadonlyArray<FeatureStateRow<FederationLinkPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<FederationLinkPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateFederationLinkInput,
	): Promise<{ record: FeatureStateRow<FederationLinkPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateFederationLinkSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextCaps = input.offeredCapabilities
			? input.offeredCapabilities.filter((c) => SUPPORTED_FEDERATION_CAPABILITIES.has(c))
			: existing.payload.negotiatedCapabilities;

		const nextPayload: FederationLinkPayload = {
			...existing.payload,
			linkStatus: input.linkStatus ?? existing.payload.linkStatus,
			negotiatedCapabilities: nextCaps,
			cloudEvent: buildCloudEventEnvelope({
				type: FEDERATED_SHARING_EVENT_TYPE,
				source: '/nrj8n/enterprise/federation',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					linkStatus: input.linkStatus ?? existing.payload.linkStatus,
					capabilityCount: nextCaps.length,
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
			featureId: 'R03-F37',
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
				featureId: 'R03-F37',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
