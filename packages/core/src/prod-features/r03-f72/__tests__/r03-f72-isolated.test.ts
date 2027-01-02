import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-15/features/r03-f72-fair-share-queue';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F72 (fair-share-queue) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017200-CreateNrj8nR03F72Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_fair_share_queue_f72');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-15/features/r03-f72-fair-share-queue.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F72 weighted deficit scheduling and backpressure', () => {
	it('apportions a saturated 1:3 queue without starving the smaller tenant', () => {
		let rows: FeatureModule.FairCandidate[] = [
			{
				tenantId: 'a',
				weight: 1,
				deficit: 0,
				queued: 1000,
				inFlight: 0,
				maxInFlight: 10,
				headCost: 1,
			},
			{
				tenantId: 'b',
				weight: 3,
				deficit: 0,
				queued: 1000,
				inFlight: 0,
				maxInFlight: 10,
				headCost: 1,
			},
		];
		let cursor: { tenantId: string | null; burst: number } = { tenantId: null, burst: 0 };
		let a = 0,
			b = 0;
		for (let i = 0; i < 400; i++) {
			const selected = FeatureModule.selectDeficitRoundRobin(rows, cursor, 1);
			cursor = selected.cursor;
			if (selected.tenantId === 'a') a++;
			else if (selected.tenantId === 'b') b++;
			rows = rows.map((row) => ({
				...row,
				deficit: selected.deficits.find((c) => c.tenantId === row.tenantId)?.deficit ?? 0,
				queued: row.queued - (selected.tenantId === row.tenantId ? 1 : 0),
			}));
		}
		expect([a, b]).toEqual([100, 300]);
	});
	it('does not assign a dedicated pool to another tenant or allow saturated tenant queue growth', () => {
		const pool: FeatureModule.PoolPolicy = {
			poolId: 'pool',
			lane: 'interactive',
			dedicatedTenantId: null,
			revision: 1,
			maxQueued: 1000,
			maxInFlight: 10,
			maxTenants: 20,
			quantumUnits: 1,
		};
		const tenant: FeatureModule.TenantFairPolicy = {
			tenantId: 'a',
			revision: 1,
			weight: 1,
			maxQueued: 10,
			maxInFlight: 2,
		};
		expect(FeatureModule.queueHasCapacity(20, 9, pool, tenant)).toBe(true);
		expect(FeatureModule.queueHasCapacity(20, 10, pool, tenant)).toBe(false);
		expect(() =>
			FeatureModule.validatePoolPolicy({ ...pool, dedicatedTenantId: 'b', maxTenants: 1 }, tenant),
		).toThrow();
		expect(
			FeatureModule.CreateFairShareQueueSchema.safeParse({
				jobId: 'job',
				executionId: 'exec',
				requestedLane: 'batch',
				tenantWeight: 100,
			}).success,
		).toBe(false);
	});
});
