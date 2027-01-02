import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-2/features/r03-f07-credential-vault';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F07 (credential-vault) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000010700-CreateNrj8nR03F07Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_core_f07_state_f07');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-2/features/r03-f07-credential-vault.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F07 tenant-bound authenticated envelope', () => {
	const key = { id: 'key-v1', key: randomBytes(32) },
		secret = Buffer.from('low-entropy-fixture'),
		binding = {
			tenantId: 'tenant-a',
			credentialId: 'credential-a',
			provider: 'oauth',
			revision: 1,
		};
	it('authenticates all context and generates independent data keys and nonces', () => {
		const sealed = FeatureModule.sealCredential(secret, binding, key),
			second = FeatureModule.sealCredential(secret, binding, key);
		expect(FeatureModule.openCredential(sealed, binding, key)).toEqual(secret);
		expect(sealed.data.ciphertext).not.toEqual(second.data.ciphertext);
		expect(sealed.wrappedKey.ciphertext).not.toEqual(second.wrappedKey.ciphertext);
		expect(JSON.stringify(sealed)).not.toContain(secret.toString());
		for (const change of [
			{ tenantId: 'tenant-b' },
			{ credentialId: 'other' },
			{ provider: 'different' },
			{ revision: 2 },
		]) {
			expect(() => FeatureModule.openCredential(sealed, { ...binding, ...change }, key)).toThrow();
		}
		expect(() =>
			FeatureModule.openCredential(sealed, binding, { id: key.id, key: randomBytes(32) }),
		).toThrow();
		expect(() =>
			FeatureModule.openCredential(
				{ ...sealed, data: { ...sealed.data, tag: '00'.repeat(16) } },
				binding,
				key,
			),
		).toThrow();
		expect(() =>
			FeatureModule.openCredential(
				{ ...sealed, wrappedKey: { ...sealed.wrappedKey, tag: '00'.repeat(16) } },
				binding,
				key,
			),
		).toThrow();
	});
	it('uses keyed tenant-scoped idempotency identity and rejects unsupported refresh', () => {
		const requestKey = randomBytes(32);
		const digest = FeatureModule.credentialRequestDigest(
			secret,
			'tenant-a',
			'actor',
			'create',
			requestKey,
		);
		expect(digest).toBe(
			FeatureModule.credentialRequestDigest(secret, 'tenant-a', 'actor', 'create', requestKey),
		);
		expect(digest).not.toBe(
			FeatureModule.credentialRequestDigest(secret, 'tenant-b', 'actor', 'create', requestKey),
		);
		expect(digest).not.toBe(
			FeatureModule.credentialRequestDigest(secret, 'tenant-a', 'actor', 'rotate', requestKey),
		);
		expect(
			FeatureModule.UpdateCredentialVaultSchema.safeParse({ action: 'refresh', version: 1 })
				.success,
		).toBe(false);
		expect(
			FeatureModule.UpdateCredentialVaultSchema.safeParse({ action: 'rotate', version: 1 }).success,
		).toBe(false);
	});
});
