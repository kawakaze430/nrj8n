import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-15/features/r03-f71-webhook-fuzzer';

import {
	projectSyntheticFixture,
	generateFuzzCases,
	sealSyntheticFixture,
	openSyntheticFixture,
} from '../../../prod-batch-15/features/r03-f71-synthetic-fuzzer';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F71 (webhook-fuzzer) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017100-CreateNrj8nR03F71Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_webhook_fuzzer_f71');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-15/features/r03-f71-webhook-fuzzer.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F71 bounded shape-only fuzz generation', () => {
	const shape = {
		type: 'object',
		properties: {
			Email: { type: 'string' },
			date: { type: 'date' },
			items: { type: 'array', items: { type: 'integer' } },
		},
	};
	it('reconstructs all values and makes deterministic unique cases across categories', () => {
		const projected = projectSyntheticFixture(shape, {
			Email: 'secret-person@example.com',
			date: 'private-date',
			items: [123456],
			dynamic: 'secret-dynamic',
		});
		const cases = generateFuzzCases(projected.fixture, 50, 'a'.repeat(64));
		expect(new Set(cases.map((c) => c.digest)).size).toBe(50);
		expect(new Set(cases.map((c) => c.category)).size).toBe(4);
		expect(generateFuzzCases(projected.fixture, 50, 'a'.repeat(64))).toEqual(cases);
		expect(JSON.stringify(cases)).not.toMatch(/secret-person|private-date|123456|secret-dynamic/);
		expect(() => generateFuzzCases({ Email: 'secret-person' }, 50, 'a'.repeat(64))).toThrow();
	});
	it('uses authenticated tenant-specific encrypted fixtures', () => {
		const key = Buffer.alloc(32, 7),
			fixture = projectSyntheticFixture(shape, { Email: 'secret' }).fixture,
			id = 'a'.repeat(64);
		const sealed = sealSyntheticFixture('tenant', id, 'key', key, fixture);
		expect(openSyntheticFixture('tenant', id, key, sealed)).toEqual(fixture);
		expect(() => openSyntheticFixture('other', id, key, sealed)).toThrow();
		expect(() => openSyntheticFixture('tenant', id, Buffer.alloc(32, 8), sealed)).toThrow();
	});
});
