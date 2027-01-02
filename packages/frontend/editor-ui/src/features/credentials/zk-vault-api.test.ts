import { vi } from 'vitest';
import { SealedVaultClient } from './zk-vault-api';

const vaultId = 'ce02257d-6891-4be1-87eb-4c28fc4c9558';
const metadata = {
	schemaVersion: 1,
	vaultId,
	version: 1,
	keyVersion: 1,
	status: 'sealed',
	algorithm: 'aes-256-gcm',
	ciphertextSha256: 'a'.repeat(64),
};
const sealed = {
	algorithm: 'aes-256-gcm' as const,
	keyVersion: 1,
	nonceHex: 'b'.repeat(24),
	ciphertextHex: 'c'.repeat(34),
};
describe('F18 native browser API boundary', () => {
	it('explicitly sends only sealed ciphertext and rejects a mismatched response', async () => {
		const transport = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(new Response(JSON.stringify({ data: metadata })))
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ data: { ...metadata, ...sealed, vaultId: 'other' } })),
			);
		const client = new SealedVaultClient(transport),
			signal = new AbortController().signal;
		const untyped = {
			...sealed,
			plaintext: 'never-send',
			recoveryPassphrase: 'never-send',
			rawKey: 'never-send',
		};
		expect(await client.create('project', vaultId, untyped, 'fixture-idempotency', signal)).toEqual(
			metadata,
		);
		const [url, init] = transport.mock.calls[0];
		expect(String(url)).toContain('/r08-zero-knowledge-e2ee-sensitive-vault-mode/project');
		expect(init?.redirect).toBe('error');
		expect(init?.credentials).toBe('same-origin');
		expect(init?.cache).toBe('no-store');
		expect(JSON.parse(String(init?.body))).toEqual({
			schemaVersion: 1,
			sealed: { vaultId, ...sealed },
		});
		await expect(client.read('project', vaultId, signal)).rejects.toThrow('Invalid vault response');
		await expect(client.read('../secret', vaultId, signal)).rejects.toThrow('Invalid project');
		expect(transport).toHaveBeenCalledTimes(2);
	});
});
