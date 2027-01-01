import { createHash } from 'node:crypto';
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
import type { PostgresBatch6FeatureRepository } from '../db/batch6-postgres-repository';

export const SSO_SCIM_AUDIT_EVENT_TYPE =
	'com.kestrel.r03.sso_saml_oidc_scim_immutable_audit_log.v1';

export class SsoScimAuditError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'SsoScimAuditError';
	}
}

export const ScimGroupMappingSchema = z.object({
	scimGroupId: z.string().min(2).max(128),
	scimGroupName: z.string().min(2).max(128),
	rebacRelation: z.enum(['owner', 'admin', 'editor', 'viewer']),
	memberIds: z.array(z.string().min(1).max(128)).min(1).max(200),
});

export const CreateSsoScimSyncSchema = z.object({
	protocol: z.enum(['saml2', 'oidc']),
	idpIssuerUrl: z.string().url(),
	acsOrRedirectUri: z.string().url(),
	scimExternalId: z.string().min(2).max(128),
	groupMappings: z.array(ScimGroupMappingSchema).min(1).max(50),
	simulatedPropagationMs: z.number().min(0).max(5000).default(18),
});

export const UpdateSsoScimSyncSchema = z.object({
	version: z.number().int().min(1),
	groupMappings: z.array(ScimGroupMappingSchema).min(1).max(50).optional(),
	suspendProvisioning: z.boolean().optional(),
	auditReason: z.string().min(3).max(240).default('scim-sync-update'),
});

export type CreateSsoScimSyncInput = z.infer<typeof CreateSsoScimSyncSchema>;
export type UpdateSsoScimSyncInput = z.infer<typeof UpdateSsoScimSyncSchema>;

export interface RebacTuple {
	object: string;
	relation: 'owner' | 'admin' | 'editor' | 'viewer';
	subject: string;
}

export interface ImmutableAuditEntry {
	sequence: number;
	action: string;
	actorId: string;
	timestamp: string;
	previousHash: string;
	entryHash: string;
}

export interface SsoScimAuditPayload {
	protocol: 'saml2' | 'oidc';
	idpIssuerUrl: string;
	acsOrRedirectUri: string;
	scimExternalId: string;
	suspended: boolean;
	rebacTuples: ReadonlyArray<RebacTuple>;
	propagationLatencyMs: number;
	slaTargetMet: boolean;
	degradedFallbackUsed: boolean;
	auditChain: ReadonlyArray<ImmutableAuditEntry>;
	auditChainHeadHash: string;
	cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
}

export type RebacTuplePropagateFn = (
	tenantId: string,
	tuples: ReadonlyArray<RebacTuple>,
) => Promise<{ propagationLatencyMs: number }>;

export function mapScimGroupsToRebacTuples(
	tenantId: string,
	groupMappings: ReadonlyArray<z.infer<typeof ScimGroupMappingSchema>>,
): RebacTuple[] {
	const tuples: RebacTuple[] = [];
	const seen = new Set<string>();
	for (const group of groupMappings) {
		for (const memberId of group.memberIds) {
			const tuple: RebacTuple = {
				object: `tenant:${tenantId}`,
				relation: group.rebacRelation,
				subject: `user:${memberId}`,
			};
			const dedupKey = `${tuple.object}#${tuple.relation}@${tuple.subject}`;
			if (!seen.has(dedupKey)) {
				seen.add(dedupKey);
				tuples.push(tuple);
			}
		}
	}
	return tuples;
}

export function appendImmutableAuditEntry(
	existingChain: ReadonlyArray<ImmutableAuditEntry>,
	params: { action: string; actorId: string; detailsDigest: string; timestamp?: string },
): ImmutableAuditEntry {
	const sequence = existingChain.length + 1;
	const previousHash =
		existingChain.length > 0 ? existingChain[existingChain.length - 1].entryHash : '0'.repeat(64);
	const timestamp = params.timestamp ?? new Date().toISOString();
	const entryHash = createHash('sha256')
		.update(
			`${sequence}|${previousHash}|${params.action}|${params.actorId}|${timestamp}|${params.detailsDigest}`,
			'utf8',
		)
		.digest('hex');

	return {
		sequence,
		action: params.action,
		actorId: params.actorId,
		timestamp,
		previousHash,
		entryHash,
	};
}

export function verifyAuditChainIntegrity(chain: ReadonlyArray<ImmutableAuditEntry>): boolean {
	if (chain.length === 0) {
		return false;
	}
	if (chain[0].previousHash !== '0'.repeat(64) || chain[0].sequence !== 1) {
		return false;
	}
	for (let i = 1; i < chain.length; i += 1) {
		if (chain[i].sequence !== i + 1 || chain[i].previousHash !== chain[i - 1].entryHash) {
			return false;
		}
	}
	return true;
}

export class SsoScimAuditService {
	private readonly circuitBreaker = new SlidingWindowCircuitBreaker({
		failureThreshold: 5,
		windowMs: 30_000,
		halfOpenCooldownMs: 15_000,
	});

	constructor(
		private readonly repo: PostgresBatch6FeatureRepository<SsoScimAuditPayload>,
		private readonly ledger: PostgresUsageLedgerRepository,
		private readonly propagateTuplesFn?: RebacTuplePropagateFn,
	) {}

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateSsoScimSyncInput,
	): Promise<{
		record: FeatureStateRow<SsoScimAuditPayload>;
		deduplicated: boolean;
		latencyMs: number;
	}> {
		const startedAt = Date.now();
		const input = CreateSsoScimSyncSchema.parse(rawInput);

		if (
			!input.idpIssuerUrl.startsWith('https://') ||
			!input.acsOrRedirectUri.startsWith('https://')
		) {
			throw new SsoScimAuditError(
				400,
				'INSECURE_SSO_ENDPOINT',
				'SSO IdP issuer and ACS/redirect URIs must use HTTPS.',
			);
		}

		const rebacTuples = mapScimGroupsToRebacTuples(principal.tenantId, input.groupMappings);

		const { result: syncOutcome, degradedFallbackUsed } = await this.circuitBreaker.execute<{
			propagationLatencyMs: number;
		}>(
			async () => {
				if (this.propagateTuplesFn) {
					return await this.propagateTuplesFn(principal.tenantId, rebacTuples);
				}
				return { propagationLatencyMs: input.simulatedPropagationMs };
			},
			() => ({
				propagationLatencyMs: Math.max(1, Date.now() - startedAt),
			}),
		);

		const detailsDigest = sha256Canonical({
			protocol: input.protocol,
			idpIssuerUrl: input.idpIssuerUrl,
			scimExternalId: input.scimExternalId,
			rebacTuples,
		});
		const genesisEntry = appendImmutableAuditEntry([], {
			action: 'scim.sync.created',
			actorId: principal.actorId,
			detailsDigest,
		});

		const slaTargetMet = syncOutcome.propagationLatencyMs < 50;
		const cloudEvent = buildCloudEventEnvelope({
			type: SSO_SCIM_AUDIT_EVENT_TYPE,
			source: '/nrj8n/enterprise/sso-scim',
			subject: input.scimExternalId,
			tenantId: principal.tenantId,
			data: {
				protocol: input.protocol,
				tupleCount: rebacTuples.length,
				propagationLatencyMs: syncOutcome.propagationLatencyMs,
				slaTargetMet,
				auditChainHeadHash: genesisEntry.entryHash,
				degradedFallbackUsed,
			},
		});

		const payload: SsoScimAuditPayload = {
			protocol: input.protocol,
			idpIssuerUrl: input.idpIssuerUrl,
			acsOrRedirectUri: input.acsOrRedirectUri,
			scimExternalId: input.scimExternalId,
			suspended: false,
			rebacTuples,
			propagationLatencyMs: syncOutcome.propagationLatencyMs,
			slaTargetMet,
			degradedFallbackUsed,
			auditChain: [genesisEntry],
			auditChainHeadHash: genesisEntry.entryHash,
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
				featureId: 'R03-F27',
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
	): Promise<ReadonlyArray<FeatureStateRow<SsoScimAuditPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<SsoScimAuditPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateSsoScimSyncInput,
	): Promise<{ record: FeatureStateRow<SsoScimAuditPayload>; latencyMs: number } | null> {
		const startedAt = Date.now();
		const input = UpdateSsoScimSyncSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			return null;
		}

		const nextTuples = input.groupMappings
			? mapScimGroupsToRebacTuples(principal.tenantId, input.groupMappings)
			: existing.payload.rebacTuples;
		const suspended = input.suspendProvisioning ?? existing.payload.suspended;

		const detailsDigest = sha256Canonical({
			id,
			suspended,
			rebacTuples: nextTuples,
			auditReason: input.auditReason,
		});
		const nextEntry = appendImmutableAuditEntry(existing.payload.auditChain, {
			action: suspended ? 'scim.sync.suspended' : 'scim.sync.updated',
			actorId: principal.actorId,
			detailsDigest,
		});
		const auditChain = [...existing.payload.auditChain, nextEntry];

		const nextPayload: SsoScimAuditPayload = {
			...existing.payload,
			suspended,
			rebacTuples: nextTuples,
			auditChain,
			auditChainHeadHash: nextEntry.entryHash,
			cloudEvent: buildCloudEventEnvelope({
				type: SSO_SCIM_AUDIT_EVENT_TYPE,
				source: '/nrj8n/enterprise/sso-scim',
				subject: id,
				tenantId: principal.tenantId,
				data: {
					suspended,
					tupleCount: nextTuples.length,
					auditChainHeadHash: nextEntry.entryHash,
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
			featureId: 'R03-F27',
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
				featureId: 'R03-F27',
				entityId: id,
				action: 'delete',
				latencyMs,
			});
		}
		return { deleted, latencyMs };
	}
}
