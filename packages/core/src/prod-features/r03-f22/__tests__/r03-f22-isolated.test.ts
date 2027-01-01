import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-5/features/r03-f22-crdt-presence';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F22 (crdt-presence) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000012200-CreateNrj8nR03F22Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_collab_crdt_snapshots_f22');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-5/features/r03-f22-crdt-presence.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F22 causally merged multi-value registers', () => {
	const op = (
		clientId: string,
		seq: number,
		deps: Record<string, number>,
		value: string,
		field = 'name',
	): FeatureModule.CausalOperation => ({
		clientId,
		seq,
		deps,
		nodeId: 'node-a',
		field,
		kind: 'set',
		value,
	});
	it('retains every concurrent edit and converges independent of delivery order', () => {
		const operations = Array.from({ length: 25 }, (_, i) => op('client-' + i, 1, {}, 'value-' + i));
		const a = operations.reduce(
			FeatureModule.applyCausalOperation,
			FeatureModule.emptyCausalState(),
		);
		const b = [...operations]
			.reverse()
			.reduce(FeatureModule.applyCausalOperation, FeatureModule.emptyCausalState());
		expect(FeatureModule.causalStateDigest(a)).toBe(FeatureModule.causalStateDigest(b));
		expect(FeatureModule.readRegister(a, 'node-a', 'name')).toMatchObject({
			status: 'conflict',
			values: expect.any(Array),
		});
		expect(a.registers[0].values).toHaveLength(25);
		const resolved = FeatureModule.applyCausalOperation(a, op('client-0', 2, a.vector, 'resolved'));
		expect(FeatureModule.readRegister(resolved, 'node-a', 'name')).toEqual({
			status: 'value',
			value: 'resolved',
		});
	});
	it('rejects missing causal operations, oversized values and injected client IDs', () => {
		expect(() =>
			FeatureModule.applyCausalOperation(
				FeatureModule.emptyCausalState(),
				op('a', 2, { a: 1 }, 'gap'),
			),
		).toThrow();
		expect(() =>
			FeatureModule.applyCausalOperation(
				FeatureModule.emptyCausalState(),
				op('a', 1, { b: 1 }, 'missing'),
			),
		).toThrow();
		expect(() =>
			FeatureModule.applyCausalOperation(
				FeatureModule.emptyCausalState(),
				op('__proto__', 1, {}, 'bad'),
			),
		).toThrow();
		expect(() =>
			FeatureModule.applyCausalOperation(
				FeatureModule.emptyCausalState(),
				op('a', 1, {}, 'x'.repeat(8193)),
			),
		).toThrow();
		expect(FeatureModule.mergeStateVectors({ a: 4 }, { a: 2, b: 1 })).toEqual({ a: 4, b: 1 });
		expect(FeatureModule.CrdtOperationSchema.safeParse({ ...op('a', 1, {}, 'bad') })).toMatchObject(
			{ success: false },
		);
	});
});
