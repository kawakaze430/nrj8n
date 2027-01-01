import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { mock } from 'vitest-mock-extended';

import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../../prod-batch-1/db/postgres-repository';
import type { PostgresBatch4FeatureRepository } from '../../../prod-batch-4/db/batch4-postgres-repository';
import * as FeatureModule from '../../../prod-batch-4/features/r03-f16-frozen-sdk';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F16 (frozen-sdk) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000011600-CreateNrj8nR03F16Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_frozen_sdk_contracts_f16');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-4/features/r03-f16-frozen-sdk.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

type Payload = FeatureModule.FrozenSdkContractPayload;
type Row = FeatureStateRow<Payload>;
const principal = { tenantId: 'tenant-a', actorId: 'actor-a' };
const validInput = {
	contractName: 'workflow',
	protocol: 'openapi3.1',
	semver: '1.0.0',
	targetLanguages: ['typescript', 'python'],
	specDocument: { openapi: '3.1.0', info: { title: 'Workflow', version: '1.0.0' }, paths: {} },
} satisfies FeatureModule.CreateFrozenSdkContractInput;

function createService(publishSdkFn?: (name: string, version: string) => Promise<void>) {
	const repo = mock<PostgresBatch4FeatureRepository<Payload>>();
	const ledger = mock<PostgresUsageLedgerRepository>();
	const rows = new Map<string, Row>();
	const key = (tenantId: string, idempotencyKey: string) =>
		JSON.stringify([tenantId, idempotencyKey]);
	repo.findByIdempotencyKey.mockImplementation((tenantId, idempotencyKey) =>
		Promise.resolve(rows.get(key(tenantId, idempotencyKey)) ?? null),
	);
	repo.createIdempotent.mockImplementation((params) => {
		const id = key(params.tenantId, params.idempotencyKey);
		const previous = rows.get(id);
		if (previous) return Promise.resolve({ record: previous, deduplicated: true });
		const record: Row = {
			...params,
			id,
			version: 1,
			createdAt: '2027-01-01T00:00:00.000Z',
			updatedAt: '2027-01-01T00:00:00.000Z',
		};
		rows.set(id, record);
		return Promise.resolve({ record, deduplicated: false });
	});
	repo.updateWithOptimisticLock.mockImplementation((params) => {
		const current = rows.get(params.id);
		if (
			!current ||
			current.tenantId !== params.tenantId ||
			current.version !== params.expectedVersion
		) {
			return Promise.reject(new Error('optimistic lock conflict'));
		}
		const updated = { ...current, ...params, version: current.version + 1 };
		rows.set(params.id, updated);
		return Promise.resolve(updated);
	});
	repo.findById.mockImplementation((tenantId, id) => {
		const row = rows.get(id);
		return Promise.resolve(row?.tenantId === tenantId ? row : null);
	});
	return {
		service: new FeatureModule.FrozenSdkContractService({ repo, ledger, publishSdkFn }),
		repo,
		ledger,
	};
}

describe('F16 frozen contract domain behavior', () => {
	it('requires strict v1 SemVer, an immutable contract, and distinct targets', () => {
		expect(FeatureModule.CreateFrozenSdkContractSchema.parse(validInput).frozen).toBe(true);
		for (const invalid of [
			{ ...validInput, frozen: false },
			{ ...validInput, semver: '1.01.0' },
			{ ...validInput, semver: '2.0.0' },
			{ ...validInput, targetLanguages: ['typescript', 'typescript'] },
			{ ...validInput, unexpected: true },
		]) {
			expect(FeatureModule.CreateFrozenSdkContractSchema.safeParse(invalid).success).toBe(false);
		}
		expect(
			FeatureModule.UpdateFrozenSdkContractSchema.safeParse({
				version: 1,
				status: 'deprecated',
				specDocument: {},
			}).success,
		).toBe(false);
	});

	it('persists the canonical document and reports local fallback', async () => {
		const { service, ledger } = createService();
		const result = await service.create(principal, 'create-one', validInput);
		expect(result.record.payload.specDocument).toEqual(validInput.specDocument);
		expect(result.record.payload.specDigestSha256).toMatch(/^[a-f0-9]{64}$/);
		expect(result.degradedFallbackUsed).toBe(true);
		expect(result.record.payload.degradedFallbackUsed).toBe(true);
		expect(ledger.append).toHaveBeenCalledTimes(1);
		await expect(
			service.create(principal, 'bad-json', {
				...validInput,
				specDocument: { invalid: Infinity },
			}),
		).rejects.toMatchObject({ code: 'INVALID_SPEC_DOCUMENT' });
	});

	it('claims before publication and rejects changed concurrent replays', async () => {
		const publisher = vi.fn().mockResolvedValue(undefined);
		const { service, repo } = createService(publisher);
		const results = await Promise.all([
			service.create(principal, 'same-key', validInput),
			service.create(principal, 'same-key', validInput),
		]);
		expect(results.filter((result) => !result.deduplicated)).toHaveLength(1);
		expect(publisher).toHaveBeenCalledTimes(1);
		expect(repo.createIdempotent).toHaveBeenCalledTimes(2);
		const replay = await service.create(principal, 'same-key', validInput);
		expect(replay.deduplicated).toBe(true);
		expect(replay.degradedFallbackUsed).toBe(false);
		await expect(
			service.create(principal, 'same-key', {
				...validInput,
				specDocument: { ...validInput.specDocument, changed: true },
			}),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		expect(publisher).toHaveBeenCalledTimes(1);
	});

	it('retains local fallback and denies deletion and cross-tenant access', async () => {
		const publisher = vi.fn().mockRejectedValue(new Error('provider unavailable'));
		const { service, repo } = createService(publisher);
		const created = await service.create(principal, 'one', validInput);
		expect(created.degradedFallbackUsed).toBe(true);
		expect(created.record.payload.specDocument).toEqual(validInput.specDocument);
		await expect(service.remove(principal, created.record.id)).rejects.toMatchObject({
			code: 'FROZEN_CONTRACT_IMMUTABLE',
		});
		await expect(
			service.remove({ tenantId: 'tenant-b', actorId: 'actor-b' }, created.record.id),
		).resolves.toBe(false);
		expect(repo.deleteById).not.toHaveBeenCalled();
	});
});
