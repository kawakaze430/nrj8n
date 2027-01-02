import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-5/features/r03-f25-feature-flags';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F25 (feature-flags) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000012500-CreateNrj8nR03F25Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_experiment_assignments_f25');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-5/features/r03-f25-feature-flags.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F25 deterministic rollout assignment', () => {
	const variants = [
		{ key: 'control', weightPercent: 70 },
		{ key: 'candidate', weightPercent: 30 },
		{ key: 'zero', weightPercent: 0 },
	];
	it('preserves cohort and variant while increasing rollout', () => {
		let count = 0;
		for (let i = 0; i < 1000; i++) {
			const args = ['tenant', 'flag', 'subject-' + i, 'salt'] as const;
			const small = FeatureModule.evaluateStickyBucket(...args, 20, false, variants),
				large = FeatureModule.evaluateStickyBucket(...args, 80, false, variants);
			expect(small.bucketBps).toBe(large.bucketBps);
			if (small.inRollout) {
				count++;
				expect(large.inRollout).toBe(true);
				expect(small.assignedVariant).toBe(large.assignedVariant);
			}
			expect(large.assignedVariant).not.toBe('zero');
			expect(
				FeatureModule.evaluateStickyBucket(...args, 100, true, variants).assignedVariant,
			).toBeNull();
		}
		expect(count).toBeGreaterThan(100);
		expect(count).toBeLessThan(300);
	});
	it('rejects invalid weights and uses trusted audience requirements', () => {
		expect(() => FeatureModule.validateFlagVariants([{ key: 'a', weightPercent: 90 }])).toThrow();
		expect(() =>
			FeatureModule.validateFlagVariants([
				{ key: 'a', weightPercent: 50 },
				{ key: 'a', weightPercent: 50 },
			]),
		).toThrow();
		expect(FeatureModule.matchesAudiences(['beta', 'staff'], ['staff', 'beta'])).toBe(true);
		expect(FeatureModule.matchesAudiences(['beta', 'staff'], ['staff'])).toBe(false);
		expect(
			FeatureModule.CreateFeatureFlagSchema.safeParse({
				flagKey: 'x1',
				rolloutPercent: 100,
				variants,
				sampleSubjectId: 'other',
			}).success,
		).toBe(false);
	});
});
