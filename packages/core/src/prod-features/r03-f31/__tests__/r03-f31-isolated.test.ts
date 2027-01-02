import { generateKeyPairSync } from 'node:crypto';
import {
	safeBundlePath,
	validatePinnedOciDigests,
	signSovereignReconcile,
	verifySovereignReconcile,
	sovereignDigest,
	type ReconcileReceipt,
	type ReconcileBinding,
} from '../../../prod-batch-7/features/r03-f31-bundle-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-7/features/r03-f31-sovereign-bundle';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F31 (sovereign-bundle) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000013100-CreateNrj8nR03F31Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_deployment_release_meta_f31');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-7/features/r03-f31-sovereign-bundle.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F31 offline scope, literal pins and signed readiness proof', () => {
	it('rejects external/unpinned references and unsafe artifact paths', () => {
		const pin = 'registry.internal:5000/nrj8n/n8n@sha256:' + 'a'.repeat(64);
		expect(() => validatePinnedOciDigests([pin], 'registry.internal:5000')).not.toThrow();
		for (const invalid of [
			'n8n:latest',
			'registry.internal:5000/n8n:latest',
			'outside.example/n8n@sha256:' + 'a'.repeat(64),
			'registry.internal:5000/../n8n@sha256:' + 'a'.repeat(64),
		])
			expect(() => validatePinnedOciDigests([invalid], 'registry.internal:5000')).toThrow();
		for (const invalid of [
			'../manifest',
			'/etc/passwd',
			'oci/../file',
			'x//y',
			'manifest.json',
			'signature.hex',
			'x\\y',
		])
			expect(safeBundlePath(invalid)).toBe(false);
		expect(safeBundlePath('oci/blobs/sha256/' + 'a'.repeat(64))).toBe(true);
	});
	it('binds actual reconciler receipt to exact expected revision, manifest, target, images and timing', () => {
		const keys = generateKeyPairSync('ed25519'),
			binding: ReconcileBinding = {
				tenantId: 'tenant',
				workspaceId: 'workspace',
				releaseId: 'release',
				targetRef: 'target',
				clusterRef: 'cluster',
				manifestDigest: sovereignDigest('manifest'),
				gitRevision: 'a'.repeat(40),
				expectedRevision: null,
				operationId: sovereignDigest('op'),
			};
		const images = ['sha256:' + 'a'.repeat(64), 'sha256:' + 'b'.repeat(64)],
			receipt: ReconcileReceipt = {
				...binding,
				keyId: 'trusted',
				observedImageDigests: images,
				localRegistryOnly: true,
				networkPolicyEnforced: true,
				ready: true,
				bootSeconds: 90.1,
			};
		const signature = signSovereignReconcile(receipt, keys.privateKey);
		expect(() =>
			verifySovereignReconcile(receipt, binding, images, signature, keys.publicKey),
		).not.toThrow();
		for (const invalid of [
			{ ...receipt, bootSeconds: 1 },
			{ ...receipt, targetRef: 'other' },
			{ ...receipt, expectedRevision: 'b'.repeat(40) },
			{ ...receipt, observedImageDigests: [images[0], images[0]] },
		])
			expect(() =>
				verifySovereignReconcile(invalid, binding, images, signature, keys.publicKey),
			).toThrow();
	});
});
