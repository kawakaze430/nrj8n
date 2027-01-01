import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-13/features/r03-f63-semantic-dedup';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F63 (semantic-dedup) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000016300-CreateNrj8nR03F63Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_semantic_event_dedup_f63');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-13/features/r03-f63-semantic-dedup.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F63 canonical scoped fingerprint and actual input boundaries', () => {
	it('suppresses 10,000 semantic retries at identity level without stripping unrelated nested business fields', () => {
		const key = Buffer.alloc(32, 7),
			scope = { tenantId: 'tenant', triggerId: 'trigger' },
			policy: FeatureModule.DedupFingerprintPolicy = {
				mode: 'semantic_hash',
				windowMinutes: 1,
				volatilePaths: ['/metadata/nonce'],
				keyId: 'fixture',
			};
		const base = { orderId: 'order', metadata: { nonce: 'first', businessTimestamp: 'fixed' } };
		const initial = FeatureModule.dedupFingerprint(policy, scope, key, base);
		const identities = new Set<string>();
		for (let i = 0; i < 10000; i++)
			identities.add(
				FeatureModule.dedupFingerprint(policy, scope, key, {
					...base,
					metadata: { ...base.metadata, nonce: 'retry-' + i },
				}).fingerprint,
			);
		expect([...identities]).toEqual([initial.fingerprint]);
		expect(
			FeatureModule.dedupFingerprint(policy, scope, key, {
				...base,
				metadata: { ...base.metadata, businessTimestamp: 'different' },
			}).fingerprint,
		).not.toBe(initial.fingerprint);
		expect(
			FeatureModule.dedupFingerprint(policy, { ...scope, tenantId: 'other' }, key, base)
				.fingerprint,
		).not.toBe(initial.fingerprint);
		expect(() =>
			FeatureModule.validateDedupPolicy({
				...policy,
				volatilePaths: ['/metadata', '/metadata/nonce'],
			}),
		).toThrow();
		expect(() =>
			FeatureModule.dedupFingerprint(
				policy,
				scope,
				key,
				JSON.parse('{"__proto__":{"injected":true}}'),
			),
		).toThrow();
		expect(FeatureModule.hitRateBasisPoints('24', '25')).toBe(9600);
	}, 30000);
});
