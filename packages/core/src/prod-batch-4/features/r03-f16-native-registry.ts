import { createHash } from 'node:crypto';
import {
	canonicalNrj8nJson,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	OptimisticLockError,
	PostgresUsageLedgerRepository,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { generateFrozenTypescriptSdk } from './r03-f16-typescript-sdk';
import { sha256Canonical } from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch4FeatureRepository } from '../db/batch4-postgres-repository';
import {
	CreateFrozenSdkContractSchema,
	UpdateFrozenSdkContractSchema,
	FrozenSdkContractService,
	FrozenSdkError,
	FROZEN_SDK_EVENT_TYPE,
	type FrozenSdkContractPayload,
	type CreateFrozenSdkContractInput,
	type UpdateFrozenSdkContractInput,
} from './r03-f16-frozen-sdk';

type Principal = { tenantId: string; actorId: string };
export interface FrozenSdkAuthority {
	authorize(principal: Principal, action: 'read' | 'publish' | 'deprecate'): Promise<boolean>;
}
const hash = (value: string) => createHash('sha256').update(value, 'utf8').digest('hex');
const json = (value: unknown) => JSON.parse(canonicalNrj8nJson(value)) as Nrj8nJson;
const required = (value: unknown): value is Record<string, unknown> =>
	!!value && typeof value === 'object' && !Array.isArray(value);
const denied = () => new FrozenSdkError(403, 'SDK_ACCESS_DENIED', 'Frozen SDK access denied.');
const missing = () => new FrozenSdkError(404, 'SDK_NOT_FOUND', 'Frozen SDK contract not found.');
export function validateNativeContract(input: CreateFrozenSdkContractInput) {
	const d = input.specDocument;
	if (Buffer.byteLength(canonicalNrj8nJson(d), 'utf8') > 512 * 1024)
		throw new FrozenSdkError(400, 'SDK_SPEC_SIZE', 'Contract exceeds 512 KiB.');
	const invalid = () =>
		new FrozenSdkError(400, 'SDK_SPEC_INVALID', 'Invalid schema-first contract.');
	if (input.protocol === 'openapi3.1') {
		if (
			typeof d.openapi !== 'string' ||
			!/^3\.1\.[0-9]+$/.test(d.openapi) ||
			!required(d.info) ||
			d.info.version !== input.semver ||
			typeof d.info.title !== 'string' ||
			!required(d.paths) ||
			Object.keys(d.paths).length === 0
		)
			throw invalid();
		for (const [path, item] of Object.entries(d.paths))
			if (!path.startsWith('/') || path.includes('..') || !required(item)) throw invalid();
	} else if (input.protocol === 'grpc-proto3') {
		if (
			typeof d.source !== 'string' ||
			!/^\s*syntax\s*=\s*"proto3"\s*;/.test(d.source) ||
			!/(?:^|\s)service\s+[A-Za-z_]\w*\s*\{/.test(d.source)
		)
			throw invalid();
		// Do not download imports or let schema text select files on the host.
		if (/\bimport\s/.test(d.source)) throw invalid();
	} else if (d.specversion !== '1.0' || typeof d.type !== 'string' || typeof d.source !== 'string')
		throw invalid();
	return d;
}
export class NativeFrozenSdkRegistry {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: FrozenSdkAuthority,
	) {}
	private async allow(p: Principal, a: 'read' | 'publish' | 'deprecate') {
		if (!(await this.authority.authorize(p, a))) throw denied();
	}
	private service(db: SqlQueryExecutor) {
		return new FrozenSdkContractService({
			repo: new PostgresBatch4FeatureRepository<FrozenSdkContractPayload>(
				db,
				'nrj8n_frozen_sdk_contracts_f16',
			),
			ledger: new PostgresUsageLedgerRepository(db),
		});
	}
	async publish(p: Principal, key: string, raw: CreateFrozenSdkContractInput) {
		await this.allow(p, 'publish');
		const input = CreateFrozenSdkContractSchema.parse(raw);
		validateNativeContract(input);
		const result = await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f16.publish',
				idempotencyKey: key,
				request: json(input),
			},
			async (db) => {
				await this.allow(p, 'publish');
				const stored = await this.service(db).create(
					p,
					hash(canonicalNrj8nJson([p.actorId, key])),
					input,
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f16:publish:' + stored.record.id,
					topic: FROZEN_SDK_EVENT_TYPE,
					payload: json({
						action: 'publish',
						id: stored.record.id,
						contractName: input.contractName,
						semver: input.semver,
						specDigestSha256: stored.record.payload.specDigestSha256,
						targetLanguages: input.targetLanguages,
					}),
				});
				return { id: stored.record.id };
			},
		);
		await this.allow(p, 'publish');
		return { record: await this.read(p, result.result.id), deduplicated: result.deduplicated };
	}
	async read(p: Principal, id: string) {
		await this.allow(p, 'read');
		const record = await this.service(this.db).getById(p.tenantId, id);
		if (!record) throw missing();
		await this.allow(p, 'read');
		return record;
	}
	async list(p: Principal, limit = 50, offset = 0) {
		await this.allow(p, 'read');
		const records = await this.service(this.db).list(p.tenantId, limit, offset);
		await this.allow(p, 'read');
		return records.map((r) => ({
			id: r.id,
			status: r.status,
			version: r.version,
			createdAt: r.createdAt,
			updatedAt: r.updatedAt,
			contractName: r.payload.contractName,
			semver: r.payload.semver,
			protocol: r.payload.protocol,
			specDigestSha256: r.payload.specDigestSha256,
			targetLanguages: r.payload.targetLanguages,
			degradedFallbackUsed: r.payload.degradedFallbackUsed,
		}));
	}
	async change(p: Principal, id: string, key: string, raw: UpdateFrozenSdkContractInput) {
		await this.allow(p, 'deprecate');
		const input = UpdateFrozenSdkContractSchema.parse(raw);
		if (input.status === 'frozen' || !input.deprecationNotice?.trim())
			throw new FrozenSdkError(
				400,
				'SDK_LIFECYCLE',
				'Require a deprecation notice and a forward lifecycle transition.',
			);
		const result = await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f16.lifecycle',
				idempotencyKey: key,
				request: json({ id, input }),
			},
			async (db) => {
				await this.allow(p, 'deprecate');
				const service = this.service(db),
					before = await service.getById(p.tenantId, id);
				if (!before) throw missing();
				if (
					before.version !== input.version ||
					before.status === 'superseded' ||
					before.status === input.status
				)
					throw new FrozenSdkError(
						409,
						'SDK_LIFECYCLE_CONFLICT',
						'Stale or invalid contract transition.',
					);
				const stored = await service.update(p, id, input).catch((error: unknown) => {
					if (error instanceof OptimisticLockError)
						throw new FrozenSdkError(409, 'SDK_LIFECYCLE_CONFLICT', 'Stale contract version.');
					throw error;
				});
				if (!stored) throw missing();
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: 'f16:lifecycle:' + id + ':' + stored.version,
					topic: FROZEN_SDK_EVENT_TYPE,
					payload: json({
						action: 'lifecycle',
						id,
						status: stored.status,
						version: stored.version,
						specDigestSha256: stored.payload.specDigestSha256,
					}),
				});
				return { id };
			},
		);
		await this.allow(p, 'deprecate');
		return { record: await this.read(p, result.result.id), deduplicated: result.deduplicated };
	}
	async artifact(p: Principal, id: string, format: 'schema' | 'typescript' = 'schema') {
		const r = await this.read(p, id);
		if (
			format === 'typescript' &&
			(r.payload.protocol !== 'openapi3.1' || !r.payload.targetLanguages.includes('typescript'))
		)
			throw new FrozenSdkError(
				422,
				'SDK_GENERATION_UNSUPPORTED',
				'TypeScript OpenAPI SDK was not requested.',
			);
		// Artifact is the exact locally validated immutable schema, never a fabricated SDK publication.
		if (sha256Canonical(r.payload.specDocument) !== r.payload.specDigestSha256)
			throw new FrozenSdkError(409, 'SDK_DIGEST_MISMATCH', 'Contract checksum mismatch.');
		const body =
			format === 'typescript'
				? generateFrozenTypescriptSdk(r.payload.specDocument)
				: r.payload.protocol === 'grpc-proto3'
					? String(r.payload.specDocument.source)
					: canonicalNrj8nJson(r.payload.specDocument);
		return {
			body,
			sha256: hash(body),
			filename:
				format === 'typescript'
					? 'client.ts'
					: r.payload.protocol === 'grpc-proto3'
						? 'contract.proto'
						: 'contract.json',
			mediaType: 'application/octet-stream',
		};
	}
}
