import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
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

const SEMVER_V1_REGEX = /^1\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

export const CreateFrozenSdkContractSchema = z.strictObject({
	contractName: z
		.string()
		.trim()
		.min(2)
		.max(128)
		.regex(/^[a-zA-Z0-9_.-]+$/),
	protocol: z.enum(['openapi3.1', 'grpc-proto3', 'cloudevents1.0']),
	semver: z
		.string()
		.max(32)
		.regex(SEMVER_V1_REGEX, 'semver must be a frozen v1.x version (e.g. 1.0.0)'),
	targetLanguages: z
		.array(z.enum(['typescript', 'python', 'go', 'java']))
		.min(1)
		.max(4)
		.refine((languages) => new Set(languages).size === languages.length, 'Duplicate languages'),
	specDocument: z.record(z.string(), z.unknown()),
	frozen: z.literal(true).default(true),
});

export const UpdateFrozenSdkContractSchema = z.strictObject({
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
	readonly targetLanguages: ReadonlyArray<'typescript' | 'python' | 'go' | 'java'>;
	readonly specDigestSha256: string;
	readonly specDocument: Record<string, unknown>;
	readonly frozen: boolean;
	readonly deprecationNotice?: string;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class FrozenSdkError extends Error {
	readonly statusCode: number;
	readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'FrozenSdkError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

function normalizeSpecDocument(document: Record<string, unknown>): Record<string, unknown> {
	let canonical: string;
	try {
		canonical = canonicalNrj8nJson(document);
	} catch {
		throw new FrozenSdkError(400, 'INVALID_SPEC_DOCUMENT', 'specDocument must be finite JSON.');
	}
	if (Buffer.byteLength(canonical, 'utf8') > 1_048_576) {
		throw new FrozenSdkError(400, 'SPEC_TOO_LARGE', 'specDocument exceeds the 1 MiB limit.');
	}
	return JSON.parse(canonical) as Record<string, unknown>;
}

function assertReplayMatches(
	record: FeatureStateRow<FrozenSdkContractPayload>,
	input: CreateFrozenSdkContractInput,
	specDigestSha256: string,
): void {
	const old = record.payload;
	if (
		old.contractName !== input.contractName ||
		old.protocol !== input.protocol ||
		old.semver !== input.semver ||
		old.specDigestSha256 !== specDigestSha256 ||
		!Object.is(old.frozen, true) ||
		old.targetLanguages.length !== input.targetLanguages.length ||
		!input.targetLanguages.every((language) => old.targetLanguages.includes(language))
	) {
		throw new FrozenSdkError(409, 'IDEMPOTENCY_PAYLOAD_CONFLICT', 'Idempotency key already used.');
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

	async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: CreateFrozenSdkContractInput,
	): Promise<{
		record: FeatureStateRow<FrozenSdkContractPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		if (
			!principal.tenantId.trim() ||
			!principal.actorId.trim() ||
			!idempotencyKey.trim() ||
			idempotencyKey.length > 256
		) {
			throw new FrozenSdkError(
				400,
				'INVALID_REQUEST_SCOPE',
				'A valid principal and key are required.',
			);
		}
		const input = CreateFrozenSdkContractSchema.parse(rawInput);

		if (Object.keys(input.specDocument).length === 0) {
			throw new FrozenSdkError(400, 'EMPTY_SPEC_DOCUMENT', 'specDocument cannot be empty.');
		}

		const specDocument = normalizeSpecDocument(input.specDocument);
		const specDigestSha256 = sha256Canonical(specDocument);
		const previous = await this.repo.findByIdempotencyKey(principal.tenantId, idempotencyKey);
		if (previous) {
			assertReplayMatches(previous, input, specDigestSha256);
			return {
				record: previous,
				deduplicated: true,
				degradedFallbackUsed: previous.payload.degradedFallbackUsed,
			};
		}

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
			specDocument,
			frozen: input.frozen,
			cloudEvent,
			degradedFallbackUsed: true,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			contractName: input.contractName,
			specDigestSha256,
		});

		const { record, deduplicated } = await this.repo
			.createIdempotent({
				tenantId: principal.tenantId,
				idempotencyKey,
				status: 'frozen',
				payload,
				auditChecksum,
			})
			.catch((error: unknown) => {
				if (
					typeof error === 'object' &&
					error !== null &&
					'code' in error &&
					error.code === '23505'
				) {
					throw new FrozenSdkError(
						409,
						'CONTRACT_VERSION_CONFLICT',
						'The tenant already has this frozen contract version.',
					);
				}
				throw error;
			});

		if (deduplicated) {
			assertReplayMatches(record, input, specDigestSha256);
			return {
				record,
				deduplicated,
				degradedFallbackUsed: record.payload.degradedFallbackUsed,
			};
		}

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F16',
			entityId: record.id,
			action: 'create',
			latencyMs: Math.max(0, Date.now() - startMs),
		});

		// The idempotent insert is the durable claim. Only the winning caller may
		// attempt remote publication; all other callers receive the stored result.
		// The local contract is usable even when no publisher is configured.
		const publishSdk = this.publishSdkFn;
		if (!publishSdk) return { record, deduplicated: false, degradedFallbackUsed: true };
		const outcome = await this.circuitBreaker.execute(
			async () => {
				await publishSdk(input.contractName, input.semver);
				return true;
			},
			() => false,
		);
		if (outcome.degradedFallbackUsed) {
			return { record, deduplicated: false, degradedFallbackUsed: true };
		}

		const published = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id: record.id,
			expectedVersion: record.version,
			status: record.status,
			payload: { ...record.payload, degradedFallbackUsed: false },
			auditChecksum,
		});
		return { record: published, deduplicated: false, degradedFallbackUsed: false };
	}

	async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<FrozenSdkContractPayload>>> {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<FrozenSdkContractPayload> | null> {
		return await this.repo.findById(tenantId, id);
	}

	async update(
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

	async remove(principal: { tenantId: string; actorId: string }, id: string): Promise<boolean> {
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return false;
		throw new FrozenSdkError(
			409,
			'FROZEN_CONTRACT_IMMUTABLE',
			'Published contracts may be deprecated or superseded, not deleted.',
		);
	}
}
