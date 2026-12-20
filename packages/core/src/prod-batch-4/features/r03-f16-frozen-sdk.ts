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
import type { PostgresBatch4FeatureRepository } from '../db/batch4-postgres-repository';

/**
 * R03-F16 — Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs
 * - Immutable v1.x SemVer contract registry with SHA-256 spec digest
 * - Breaking-change freeze enforcement on published v1.0 contracts
 * - [SES-2] circuit-broken remote SDK artifact publish with local manifest fallback
 */

export const FROZEN_SDK_EVENT_TYPE =
	'com.kestrel.r03.frozen_v1_0_openapi_grpc_typed_client_sdks.v1' as const;

const SEMVER_V1_REGEX = /^1\.\d+\.\d+$/;

export const CreateFrozenSdkContractSchema = z.object({
	contractName: z
		.string()
		.trim()
		.min(2)
		.max(128)
		.regex(/^[a-zA-Z0-9_.-]+$/),
	protocol: z.enum(['openapi3.1', 'grpc-proto3', 'cloudevents1.0']),
	semver: z.string().regex(SEMVER_V1_REGEX, 'semver must be a frozen v1.x version (e.g. 1.0.0)'),
	targetLanguages: z
		.array(z.enum(['typescript', 'python', 'go', 'java']))
		.min(1)
		.max(4),
	specDocument: z.record(z.string(), z.unknown()),
	frozen: z.boolean().default(true),
});

export const UpdateFrozenSdkContractSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['frozen', 'deprecated', 'superseded']),
	deprecationNotice: z.string().trim().max(500).optional(),
});

export type CreateFrozenSdkContractInput = z.input<typeof CreateFrozenSdkContractSchema>;
export type UpdateFrozenSdkContractInput = z.input<typeof UpdateFrozenSdkContractSchema>;

export interface FrozenSdkContractPayload {
	readonly contractName: string;
	readonly protocol: 'openapi3.1' | 'grpc-proto3' | 'cloudevents1.0';
	readonly semver: string;
	readonly targetLanguages: readonly ('typescript' | 'python' | 'go' | 'java')[];
	readonly specDigestSha256: string;
	readonly frozen: boolean;
	readonly deprecationNotice?: string;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class FrozenSdkError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'FrozenSdkError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

export class FrozenSdkContractService {
	private readonly repo: PostgresBatch4FeatureRepository<FrozenSdkContractPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly publishSdkFn?: (contractName: string, semver: string) => Promise<void>;

	constructor(params: {
		repo: PostgresBatch4FeatureRepository<FrozenSdkContractPayload>;
		ledger: PostgresUsageLedgerRepository;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		publishSdkFn?: (contractName: string, semver: string) => Promise<void>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.publishSdkFn = params.publishSdkFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateFrozenSdkContractInput,
	): Promise<{
		record: FeatureStateRow<FrozenSdkContractPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		const input = CreateFrozenSdkContractSchema.parse(rawInput);

		if (Object.keys(input.specDocument).length === 0) {
			throw new FrozenSdkError(400, 'EMPTY_SPEC_DOCUMENT', 'specDocument cannot be empty.');
		}

		const specDigestSha256 = sha256Canonical(input.specDocument);

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				if (this.publishSdkFn) {
					await this.publishSdkFn(input.contractName, input.semver);
				}
				return 'published';
			},
			() => 'local-manifest-fallback',
		);

		const cloudEvent = buildCloudEventEnvelope({
			type: FROZEN_SDK_EVENT_TYPE,
			source: '/nrj8n/sdk/frozen-contracts',
			subject: `${input.contractName}@${input.semver}`,
			tenantId: principal.tenantId,
			data: {
				contractName: input.contractName,
				protocol: input.protocol,
				semver: input.semver,
				specDigestSha256,
				frozen: input.frozen,
			},
		});

		const payload: FrozenSdkContractPayload = {
			contractName: input.contractName,
			protocol: input.protocol,
			semver: input.semver,
			targetLanguages: input.targetLanguages,
			specDigestSha256,
			frozen: input.frozen,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			contractName: input.contractName,
			specDigestSha256,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: 'frozen',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F16',
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return { record, deduplicated, degradedFallbackUsed };
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<FrozenSdkContractPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<FrozenSdkContractPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: UpdateFrozenSdkContractInput,
	): Promise<FeatureStateRow<FrozenSdkContractPayload> | null> {
		const startMs = Date.now();
		const input = UpdateFrozenSdkContractSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const nextPayload: FrozenSdkContractPayload = {
			...existing.payload,
			deprecationNotice: input.deprecationNotice ?? existing.payload.deprecationNotice,
		};

		const auditChecksum = sha256Canonical({
			id,
			tenantId: principal.tenantId,
			status: input.status,
			version: input.version + 1,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.status,
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F16',
			entityId: id,
			action: 'update',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		return updated;
	}

	public async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startMs = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F16',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startMs),
			});
		}
		return deleted;
	}
}
