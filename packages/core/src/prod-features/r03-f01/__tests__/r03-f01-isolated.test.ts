import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { mock } from 'vitest-mock-extended';

import type {
	FeatureStateRow,
	PostgresFeatureStateRepository,
	PostgresUsageLedgerRepository,
} from '../../../prod-batch-1/db/postgres-repository';
import * as FeatureModule from '../../../prod-batch-1/features/r03-f01-durable-dag';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F01 (durable-dag) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000010100-CreateNrj8nR03F01Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_core_f01_state_f01');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-1/features/r03-f01-durable-dag.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

type Payload = FeatureModule.DurableDagPayload;
type Row = FeatureStateRow<Payload>;
const principal = { tenantId: 'tenant-a', actorId: 'actor-a' };
const nodes = [
	{ id: 'b', type: 'task', dependsOn: ['a'], config: { secret: 'never-plaintext' } },
	{ id: 'a', type: 'task', dependsOn: [], config: {} },
];
const input = { workflowName: 'Durable', nodes, initialContext: { count: 1 } };
const keyHex = '42'.repeat(32);

function setup(dispatch?: (order: readonly string[], context: unknown) => Promise<void>) {
	const repo = mock<PostgresFeatureStateRepository<Payload>>();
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
	repo.findById.mockImplementation((tenantId, id) => {
		const row = rows.get(id);
		return Promise.resolve(row?.tenantId === tenantId ? row : null);
	});
	repo.updateWithOptimisticLock.mockImplementation((params) => {
		const existing = rows.get(params.id);
		if (
			!existing ||
			existing.tenantId !== params.tenantId ||
			existing.version !== params.expectedVersion
		) {
			return Promise.reject(new Error('VERSION_CONFLICT'));
		}
		const updated = { ...existing, ...params, version: existing.version + 1 };
		rows.set(params.id, updated);
		return Promise.resolve(updated);
	});
	repo.deleteVersioned.mockImplementation((tenantId, id, version) => {
		const row = rows.get(id);
		if (!row || row.tenantId !== tenantId || row.version !== version) {
			return Promise.resolve(false);
		}
		return Promise.resolve(rows.delete(id));
	});
	const service = new FeatureModule.DurableDagWorkflowService({
		repo,
		ledger,
		encryptionKeyHex: keyHex,
		poolDispatchFn: dispatch,
	});
	return { service, repo, ledger };
}

describe('F01 durable DAG domain behavior', () => {
	it('sorts deterministically and rejects malformed dependency graphs', () => {
		expect(FeatureModule.validateAndSortDag(nodes)).toEqual(['a', 'b']);
		expect(FeatureModule.validateAndSortDag([...nodes].reverse())).toEqual(['a', 'b']);
		for (const invalid of [
			[nodes[0], nodes[0]],
			[{ ...nodes[0], dependsOn: ['unknown'] }, nodes[1]],
			[{ ...nodes[0], dependsOn: ['a', 'a'] }, nodes[1]],
			[nodes[0], { ...nodes[1], dependsOn: ['b'] }],
		]) {
			expect(() => FeatureModule.validateAndSortDag(invalid)).toThrow();
		}
		expect(() => FeatureModule.validateAndSortDag([])).toThrow();
	});

	it('persists encrypted definition and checkpoint with tenant-bound keys', async () => {
		const { service } = setup();
		const result = await service.create(principal, 'key-1', input);
		expect(result.record.status).toBe('checkpointed');
		expect(result.degradedFallbackUsed).toBe(true);
		expect(service.decryptCheckpoint(result.record)).toEqual(input.initialContext);
		expect(service.decryptDefinition(result.record)).toEqual([nodes[1], nodes[0]]);
		expect(JSON.stringify(result.record.payload)).not.toContain('never-plaintext');
		expect(() =>
			service.decryptCheckpoint({ ...result.record, tenantId: 'tenant-b' }),
		).toThrow();
		expect(() =>
			service.decryptCheckpoint({ ...result.record, idempotencyKey: 'another-key' }),
		).toThrow();
	});

	it('claims durable state before dispatch and prevents duplicate or mismatched writes', async () => {
		const dispatch = vi.fn().mockResolvedValue(undefined);
		const { service, ledger } = setup(dispatch);
		const results = await Promise.all([
			service.create(principal, 'same-key', input),
			service.create(principal, 'same-key', input),
		]);
		expect(results.filter((result) => !result.deduplicated)).toHaveLength(1);
		expect(dispatch).toHaveBeenCalledTimes(1);
		expect(ledger.append).toHaveBeenCalledTimes(1);
		const replay = await service.create(principal, 'same-key', input);
		expect(replay.deduplicated).toBe(true);
		expect(replay.record.status).toBe('queued');
		await expect(
			service.create(principal, 'same-key', { ...input, initialContext: { count: 2 } }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		expect(dispatch).toHaveBeenCalledTimes(1);
	});

	it('rejects early completion, out-of-order nodes, stale versions, and terminal mutation', async () => {
		const { service, repo } = setup();
		const { record } = await service.create(principal, 'state-1', input);
		await expect(
			service.update(principal, record.id, {
				version: record.version,
				status: 'running',
				completedNodeId: 'b',
			}),
		).rejects.toMatchObject({ code: 'NODE_DEPENDENCIES_INCOMPLETE' });
		await expect(
			service.update(principal, record.id, { version: record.version, status: 'completed' }),
		).rejects.toMatchObject({ code: 'WORKFLOW_INCOMPLETE' });
		await expect(service.remove(principal, record.id)).rejects.toMatchObject({
			code: 'WORKFLOW_ACTIVE',
		});
		const a = await service.update(principal, record.id, {
			version: record.version,
			status: 'running',
			completedNodeId: 'a',
			checkpointState: { count: 2 },
		});
		expect(a?.payload.completedNodes).toEqual(['a']);
		expect(a && service.decryptCheckpoint(a)).toEqual({ count: 2 });
		await expect(
			service.update(principal, record.id, {
				version: record.version,
				status: 'running',
				completedNodeId: 'b',
			}),
		).rejects.toThrow('VERSION_CONFLICT');
		if (!a) throw new Error('Expected first checkpoint.');
		const b = await service.update(principal, record.id, {
			version: a.version,
			status: 'completed',
			completedNodeId: 'b',
		});
		expect(b?.payload.completedNodes).toEqual(['a', 'b']);
		if (!b) throw new Error('Expected terminal execution.');
		await expect(
			service.update(principal, b.id, { version: b.version, status: 'running' }),
		).rejects.toMatchObject({ code: 'INVALID_STATE_TRANSITION' });
		await expect(
			service.remove({ tenantId: 'tenant-b', actorId: 'actor-b' }, b.id),
		).resolves.toBe(false);
		expect(repo.deleteVersioned).not.toHaveBeenCalled();
		await expect(service.remove(principal, b.id)).resolves.toBe(true);
	});
});
