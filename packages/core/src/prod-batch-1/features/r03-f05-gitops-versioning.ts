import { timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
} from '../db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	canonicalJson,
	hmacSha256Hex,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../shared/resilience-and-crypto';

const FEATURE_ID = 'R03-F05';
const CLOUD_EVENT_TYPE = 'com.kestrel.r03.gitops_workflow_versioning.v1';
const CLOUD_EVENT_SOURCE = '/kestrel/r03/gitops-versioning';
const GENESIS_DIGEST = '0'.repeat(64);
const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;

export const CreateGitOpsVersionSchema = z.object({
	workflowId: z.string().min(1),
	branch: z
		.string()
		.min(1)
		.regex(/^[a-zA-Z0-9._/-]+$/),
	semver: z.string().regex(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/),
	parentDigest: z.string().length(64).optional(),
	workflowDefinition: z.record(z.string(), z.unknown()),
	requiredPolicyChecks: z.array(z.string()).default(['lint', 'schema', 'security']),
	passedPolicyChecks: z.array(z.string()).default(['lint', 'schema', 'security']),
});

export const UpdateGitOpsVersionSchema = z.object({
	version: z.number().int().min(1),
	action: z.enum(['promote', 'rollback', 'revoke']),
	targetEnvironment: z.enum(['staging', 'production', 'archived']),
	signatureHex: z.string().optional(),
});

export type CreateGitOpsVersionInput = z.infer<typeof CreateGitOpsVersionSchema>;
export type UpdateGitOpsVersionInput = z.infer<typeof UpdateGitOpsVersionSchema>;
export type GitOpsEnvironment = 'draft' | 'staging' | 'production' | 'archived';

export interface GitOpsPrincipal {
	readonly tenantId: string;
	readonly actorId: string;
}

export interface GitOpsCloudEventData {
	readonly workflowId: string;
	readonly branch: string;
	readonly semver: string;
	readonly parentDigest: string;
	readonly contentDigest: string;
	readonly commitSignatureHex: string;
	readonly policyVerified: boolean;
	readonly environment: GitOpsEnvironment;
	readonly degradedFallbackUsed: boolean;
}

export interface GitOpsVersionPayload {
	readonly workflowId: string;
	readonly branch: string;
	readonly semver: string;
	readonly parentDigest: string;
	readonly contentDigest: string;
	readonly commitSignatureHex: string;
	readonly policyVerified: boolean;
	readonly environment: GitOpsEnvironment;
	readonly cloudEvent: CloudEventEnvelope<GitOpsCloudEventData>;
	readonly degradedFallbackUsed: boolean;
}

export interface GitOpsVersioningServiceOptions {
	readonly repo: PostgresFeatureStateRepository<GitOpsVersionPayload>;
	readonly ledger: PostgresUsageLedgerRepository;
	readonly signingSecret: string;
	readonly circuitBreaker?: SlidingWindowCircuitBreaker;
	readonly gitSyncFn?: (digest: string, branch: string) => Promise<void>;
}

export class GitOpsVersioningError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'GitOpsVersioningError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

interface SignableCommitFields {
	readonly workflowId: string;
	readonly branch: string;
	readonly semver: string;
	readonly parentDigest: string;
	readonly contentDigest: string;
	readonly policyVerified: boolean;
}

function timingSafeHexEqual(expectedHex: string, candidateHex: string): boolean {
	if (!HEX_64_REGEX.test(expectedHex) || !HEX_64_REGEX.test(candidateHex)) {
		return false;
	}
	const expectedBuf = Buffer.from(expectedHex, 'hex');
	const candidateBuf = Buffer.from(candidateHex, 'hex');
	if (expectedBuf.length !== candidateBuf.length) {
		return false;
	}
	return timingSafeEqual(expectedBuf, candidateBuf);
}

export class GitOpsVersioningService {
	private readonly repo: PostgresFeatureStateRepository<GitOpsVersionPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly signingSecret: string;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly gitSyncFn?: (digest: string, branch: string) => Promise<void>;

	constructor(options: GitOpsVersioningServiceOptions) {
		if (options.signingSecret.trim().length < 32) {
			throw new Error('GitOps signingSecret must be at least 32 non-whitespace characters.');
		}
		this.repo = options.repo;
		this.ledger = options.ledger;
		this.signingSecret = options.signingSecret;
		this.circuitBreaker = options.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.gitSyncFn = options.gitSyncFn;
	}

	private computeCommitSignature(fields: SignableCommitFields): string {
		const signingMaterial = canonicalJson({
			workflowId: fields.workflowId,
			branch: fields.branch,
			semver: fields.semver,
			parentDigest: fields.parentDigest,
			contentDigest: fields.contentDigest,
			policyVerified: fields.policyVerified,
		});
		return hmacSha256Hex(signingMaterial, this.signingSecret);
	}

	public verifySignature(payload: GitOpsVersionPayload): boolean {
		const expectedHex = this.computeCommitSignature({
			workflowId: payload.workflowId,
			branch: payload.branch,
			semver: payload.semver,
			parentDigest: payload.parentDigest,
			contentDigest: payload.contentDigest,
			policyVerified: payload.policyVerified,
		});
		return timingSafeHexEqual(expectedHex, payload.commitSignatureHex);
	}

	public async create(
		principal: GitOpsPrincipal,
		idempotencyKey: string,
		input: CreateGitOpsVersionInput,
	): Promise<{
		record: FeatureStateRow<GitOpsVersionPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startedAt = Date.now();
		const parsed = CreateGitOpsVersionSchema.parse(input);

		const missingChecks = parsed.requiredPolicyChecks.filter(
			(check) => !parsed.passedPolicyChecks.includes(check),
		);
		if (missingChecks.length > 0) {
			throw new GitOpsVersioningError(
				403,
				'GITOPS_POLICY_FAILED',
				`GitOps policy gate failed; missing required checks: ${missingChecks.join(', ')}.`,
			);
		}

		const parentDigest = parsed.parentDigest ?? GENESIS_DIGEST;
		const contentDigest = sha256Canonical(parsed.workflowDefinition);
		const commitSignatureHex = this.computeCommitSignature({
			workflowId: parsed.workflowId,
			branch: parsed.branch,
			semver: parsed.semver,
			parentDigest,
			contentDigest,
			policyVerified: true,
		});

		const syncResult = await this.circuitBreaker.execute<boolean>(
			async () => {
				if (this.gitSyncFn) {
					await this.gitSyncFn(contentDigest, parsed.branch);
				}
				return true;
			},
			() => false,
		);
		const degradedFallbackUsed = syncResult.degradedFallbackUsed;

		const eventData: GitOpsCloudEventData = {
			workflowId: parsed.workflowId,
			branch: parsed.branch,
			semver: parsed.semver,
			parentDigest,
			contentDigest,
			commitSignatureHex,
			policyVerified: true,
			environment: 'draft',
			degradedFallbackUsed,
		};

		const cloudEvent = buildCloudEventEnvelope<GitOpsCloudEventData>({
			type: CLOUD_EVENT_TYPE,
			source: CLOUD_EVENT_SOURCE,
			subject: `${parsed.workflowId}@${parsed.semver}`,
			tenantId: principal.tenantId,
			data: eventData,
		});

		const payload: GitOpsVersionPayload = {
			workflowId: parsed.workflowId,
			branch: parsed.branch,
			semver: parsed.semver,
			parentDigest,
			contentDigest,
			commitSignatureHex,
			policyVerified: true,
			environment: 'draft',
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical(payload);
		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: 'draft',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: FEATURE_ID,
			entityId: record.id,
			action: deduplicated ? 'gitops_version_create_deduplicated' : 'gitops_version_created',
			latencyMs: Date.now() - startedAt,
		});

		return {
			record,
			deduplicated,
			degradedFallbackUsed,
		};
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<GitOpsVersionPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<GitOpsVersionPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async transition(
		principal: GitOpsPrincipal,
		id: string,
		input: UpdateGitOpsVersionInput,
	): Promise<FeatureStateRow<GitOpsVersionPayload>> {
		const startedAt = Date.now();
		const parsed = UpdateGitOpsVersionSchema.parse(input);

		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new GitOpsVersioningError(
				404,
				'GITOPS_VERSION_NOT_FOUND',
				`GitOps version ${id} not found for tenant ${principal.tenantId}.`,
			);
		}

		if (parsed.signatureHex !== undefined) {
			const expectedHex = this.computeCommitSignature({
				workflowId: existing.payload.workflowId,
				branch: existing.payload.branch,
				semver: existing.payload.semver,
				parentDigest: existing.payload.parentDigest,
				contentDigest: existing.payload.contentDigest,
				policyVerified: existing.payload.policyVerified,
			});
			if (!timingSafeHexEqual(expectedHex, parsed.signatureHex)) {
				throw new GitOpsVersioningError(
					403,
					'GITOPS_SIGNATURE_INVALID',
					'Provided commit signature failed verification.',
				);
			}
		}

		if (parsed.targetEnvironment === 'production' && !this.verifySignature(existing.payload)) {
			throw new GitOpsVersioningError(
				403,
				'GITOPS_SIGNATURE_INVALID',
				'Stored commit signature verification failed; refusing promotion to production.',
			);
		}

		const nextStatus =
			parsed.action === 'revoke'
				? 'revoked'
				: parsed.action === 'rollback'
					? 'rolled_back'
					: parsed.targetEnvironment;

		const updatedEventData: GitOpsCloudEventData = {
			workflowId: existing.payload.workflowId,
			branch: existing.payload.branch,
			semver: existing.payload.semver,
			parentDigest: existing.payload.parentDigest,
			contentDigest: existing.payload.contentDigest,
			commitSignatureHex: existing.payload.commitSignatureHex,
			policyVerified: existing.payload.policyVerified,
			environment: parsed.targetEnvironment,
			degradedFallbackUsed: existing.payload.degradedFallbackUsed,
		};

		const updatedCloudEvent = buildCloudEventEnvelope<GitOpsCloudEventData>({
			type: CLOUD_EVENT_TYPE,
			source: CLOUD_EVENT_SOURCE,
			subject: `${existing.payload.workflowId}@${existing.payload.semver}`,
			tenantId: principal.tenantId,
			data: updatedEventData,
		});

		const updatedPayload: GitOpsVersionPayload = {
			...existing.payload,
			environment: parsed.targetEnvironment,
			cloudEvent: updatedCloudEvent,
		};

		const auditChecksum = sha256Canonical(updatedPayload);
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: parsed.version,
			status: nextStatus,
			payload: updatedPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: FEATURE_ID,
			entityId: updated.id,
			action: `gitops_version_${parsed.action}_${parsed.targetEnvironment}`,
			latencyMs: Date.now() - startedAt,
		});

		return updated;
	}

	public async remove(principal: GitOpsPrincipal, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: FEATURE_ID,
				entityId: id,
				action: 'gitops_version_removed',
				latencyMs: Date.now() - startedAt,
			});
		}
		return deleted;
	}
}
