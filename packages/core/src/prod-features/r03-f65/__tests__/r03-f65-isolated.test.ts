import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-13/features/r03-f65-schema-drift';

import {
	detectSchemaDrift,
	driftHash,
	verifyDriftRenames,
} from '../../../prod-batch-13/features/r03-f65-contract';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F65 (schema-drift) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000016500-CreateNrj8nR03F65Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_schema_drift_mapper_f65');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-13/features/r03-f65-schema-drift.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F65 verified schema admission', () => {
	const contract = {
		type: 'object',
		properties: {
			customer: { type: 'string' },
			items: {
				type: 'array',
				items: {
					type: 'object',
					properties: { id: { type: 'integer' } },
					required: ['id'],
					additionalProperties: false,
				},
			},
		},
		required: ['customer', 'items'],
		additionalProperties: false,
	};
	const payload = { customerName: 'customer-value', items: [{ id: 42 }] };
	it('detects missing, unexpected and nested incompatible fields', () => {
		expect(detectSchemaDrift(contract, payload)).toEqual([
			{ path: '/customer', reason: 'missing' },
			{ path: '/customerName', reason: 'unexpected' },
		]);
		expect(detectSchemaDrift(contract, { customer: 'ok', items: [{ id: '42' }] })).toEqual([
			{ path: '/items/0/id', reason: 'type' },
		]);
		expect(detectSchemaDrift(contract, { customer: 'ok', items: [{ id: 42 }] })).toEqual([]);
	});
	it('verifies actual renames and rejects fabricated or destructive mappings', () => {
		const proposal = [{ fromObserved: 'customerName', toExpected: 'customer' }];
		expect(verifyDriftRenames(contract, payload, proposal)).toEqual(proposal);
		expect(() => verifyDriftRenames(contract, { ...payload, customerName: 1 }, proposal)).toThrow();
		expect(() =>
			verifyDriftRenames(contract, { ...payload, customer: 'existing' }, proposal),
		).toThrow();
		expect(() =>
			verifyDriftRenames(contract, payload, [{ fromObserved: 'items', toExpected: 'customer' }]),
		).toThrow();
		expect(() =>
			verifyDriftRenames(contract, payload, [
				{ fromObserved: 'customerName', toExpected: '__proto__' },
			]),
		).toThrow();
		expect(() => verifyDriftRenames(contract, { ...payload, items: [{}] }, proposal)).toThrow();
	});
	it('fails closed on unsupported validation keywords and hostile input', () => {
		expect(() => detectSchemaDrift({ ...contract, anyOf: [] }, payload)).toThrow();
		expect(() => detectSchemaDrift(contract, JSON.parse('{"__proto__":{}}'))).toThrow();
		expect(() =>
			detectSchemaDrift(contract, { customer: 'x', items: [{ id: Infinity }] }),
		).toThrow();
		expect(() =>
			detectSchemaDrift(contract, { customer: 'x', items: Array(30000).fill({ id: 1 }) }),
		).toThrow();
		expect(driftHash({ b: 1, a: 'x' })).toBe(driftHash({ a: 'x', b: 1 }));
	});
});
