import {
	validateOfflineMutation,
	canonicalOfflineMutation,
	validateOfflineReceipt,
} from 'n8n-workflow';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-7/features/r03-f34-offline-pwa';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F34 (offline-pwa) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000013400-CreateNrj8nR03F34Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_mobile_sync_cursors_f34');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-7/features/r03-f34-offline-pwa.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F34 actual draft mutation protocol', () => {
	it('requires exact sequence, revision, scoped draft payload and canonical digest', () => {
		const mutation = {
			sequence: 1,
			mutationId: randomUUID(),
			kind: 'workflow-draft',
			resourceRef: 'draft',
			expectedRevision: 0,
			payload: { b: 2, a: 1 },
		};
		expect(canonicalOfflineMutation(mutation)).toContain('"payload":{"a":1,"b":2}');
		expect(FeatureModule.offlineMutationDigest(mutation)).toBe(
			FeatureModule.offlineMutationDigest({ ...mutation, payload: { a: 1, b: 2 } }),
		);
		for (const invalid of [
			{ ...mutation, sequence: 0 },
			{ ...mutation, kind: 'execute-workflow' },
			{ ...mutation, expectedRevision: -1 },
			{ ...mutation, unexpected: true },
			{ ...mutation, payload: JSON.parse('{"__proto__":{"bad":1}}') },
		])
			expect(() => validateOfflineMutation(invalid)).toThrow();
		expect(() =>
			validateOfflineReceipt({
				sequence: 1,
				mutationId: mutation.mutationId,
				digest: 'a'.repeat(64),
				newRevision: 1,
			}),
		).not.toThrow();
		expect(() =>
			validateOfflineReceipt({
				sequence: 1,
				mutationId: mutation.mutationId,
				digest: 'fake',
				newRevision: 1,
			}),
		).toThrow();
	});
});
