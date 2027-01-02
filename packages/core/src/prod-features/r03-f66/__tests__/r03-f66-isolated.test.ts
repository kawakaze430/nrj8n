import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-14/features/r03-f66-subworkflow-registry';

import {
	parseRegistrySemver,
	compareRegistrySemver,
} from '../../../prod-batch-14/features/r03-f66-semver';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F66 (subworkflow-registry) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000016600-CreateNrj8nR03F66Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_subworkflow_registry_f66');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-14/features/r03-f66-subworkflow-registry.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F66 complete version precedence', () => {
	it('orders SemVer with numeric prerelease and ignores build for precedence', () => {
		const seq = [
			'1.0.0-alpha',
			'1.0.0-alpha.1',
			'1.0.0-alpha.beta',
			'1.0.0-beta',
			'1.0.0-beta.2',
			'1.0.0-beta.11',
			'1.0.0-rc.1',
			'1.0.0',
			'1.4.2',
			'2.0.0',
		];
		for (let i = 1; i < seq.length; i++) expect(compareRegistrySemver(seq[i - 1], seq[i])).toBe(-1);
		expect(compareRegistrySemver('1.0.0+build.1', '1.0.0+build.2')).toBe(0);
		expect(compareRegistrySemver('999999999999999999999.0.0', '2.0.0')).toBe(1);
		for (const v of ['01.0.0', '1.0.0-01', '1.0.0-', '1.0', 'v1.0.0'])
			expect(() => parseRegistrySemver(v)).toThrow();
	});
});
