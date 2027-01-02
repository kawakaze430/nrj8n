import { webcrypto } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { deepCopy } from 'n8n-workflow';

import {
	generateVaultKey,
	openVaultSecret,
	sealVaultSecret,
	generateRecoverableVaultKey,
	recoverVaultKey,
	parseVaultRecoveryPackage,
} from './zk-vault-crypto';

describe('F18 user-held ciphertext protocol', () => {
	afterEach(() => vi.unstubAllGlobals());
	it('authenticates a Unicode secret and never includes the plaintext or key in envelope', async () => {
		vi.stubGlobal('crypto', webcrypto);
		const key = await generateVaultKey();
		const scope = {
			tenantId: 'tenant-one',
			vaultId: 'ce02257d-6891-4be1-87eb-4c28fc4c9558',
			keyVersion: 1,
			version: 1,
		};
		const secret = 'private-秘密-🔒';
		const first = await sealVaultSecret(key, scope, secret),
			second = await sealVaultSecret(key, scope, secret);
		expect(first.nonceHex).not.toBe(second.nonceHex);
		expect(JSON.stringify(first)).not.toContain(secret);
		expect(Object.keys(first).sort()).toEqual([
			'algorithm',
			'ciphertextHex',
			'keyVersion',
			'nonceHex',
		]);
		expect(key.extractable).toBe(false);
		expect(await openVaultSecret(key, scope, first)).toBe(secret);
		for (const changed of [
			{ ...scope, tenantId: 'tenant-two' },
			{ ...scope, vaultId: '13afef15-a5ac-42dc-84ac-dcc07baa7350' },
			{ ...scope, version: 2 },
			{ ...scope, keyVersion: 2 },
		]) {
			await expect(openVaultSecret(key, changed, first)).rejects.toThrow();
		}
		const tampered = {
			...first,
			ciphertextHex:
				(first.ciphertextHex.startsWith('00') ? '01' : '00') + first.ciphertextHex.slice(2),
		};
		await expect(openVaultSecret(key, scope, tampered)).rejects.toThrow();
		await expect(openVaultSecret(await generateVaultKey(), scope, first)).rejects.toThrow();
		await expect(sealVaultSecret(key, scope, '')).rejects.toThrow();
		await expect(sealVaultSecret(key, scope, 'x'.repeat(8193))).rejects.toThrow();
	});
});

describe('F18 user-controlled recovery file', () => {
	afterEach(() => vi.unstubAllGlobals());
	it('restores only the exact vault generation and retains a nonextractable key', async () => {
		vi.stubGlobal('crypto', webcrypto);
		const scope = {
				tenantId: 'tenant-one',
				vaultId: 'ce02257d-6891-4be1-87eb-4c28fc4c9558',
				keyVersion: 1,
				version: 1,
			},
			pass = 'unique fixture recovery passphrase';
		const { key, recovery } = await generateRecoverableVaultKey(scope, pass),
			secret = 'private recovery 🔒';
		expect(key.extractable).toBe(false);
		expect(JSON.stringify(recovery)).not.toContain(pass);
		const sealed = await sealVaultSecret(key, scope, secret);
		const restored = await recoverVaultKey(scope, deepCopy(recovery), pass);
		expect(restored.extractable).toBe(false);
		expect(await openVaultSecret(restored, scope, sealed)).toBe(secret);
		await expect(
			recoverVaultKey(scope, recovery, 'incorrect separate passphrase'),
		).rejects.toThrow();
		await expect(recoverVaultKey({ ...scope, keyVersion: 2 }, recovery, pass)).rejects.toThrow();
		await expect(
			recoverVaultKey({ ...scope, tenantId: 'other' }, recovery, pass),
		).rejects.toThrow();
		await expect(
			recoverVaultKey(
				scope,
				{
					...recovery,
					wrappedKeyHex:
						(recovery.wrappedKeyHex.startsWith('00') ? '01' : '00') +
						recovery.wrappedKeyHex.slice(2),
				},
				pass,
			),
		).rejects.toThrow();
		expect(() => parseVaultRecoveryPackage({ ...recovery, iterations: 1 })).toThrow();
		expect(() => parseVaultRecoveryPackage({ ...recovery, rawKey: 'secret' })).toThrow();
		await expect(crypto.subtle.exportKey('raw', restored)).rejects.toThrow();
	}, 20000);
});
