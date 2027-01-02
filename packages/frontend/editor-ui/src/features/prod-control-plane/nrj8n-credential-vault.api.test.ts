import { describe, expect, it, vi, afterEach } from 'vitest';
import {
	changeVault,
	createVault,
	listVault,
	parseVaultRecord,
	vaultProgress,
} from './nrj8n-credential-vault.api';

const id = '11111111-1111-4111-8111-111111111111';
const key = '22222222-2222-4222-8222-222222222222';
const row = {
	id,
	status: 'active',
	version: 1,
	revision: 1,
	credentialName: 'Vault fixture',
	provider: 'service-key',
	oauthScopes: ['read'],
	expiresAt: '2027-01-02T08:00:00.000Z',
};
afterEach(() => vi.unstubAllGlobals());

describe('F07 native credential vault metadata API', () => {
	it('accepts only scoped, versioned metadata; rejects secret-bearing and inconsistent records', () => {
		const wire = { ...row, schemaVersion: 1 };
		expect(parseVaultRecord(wire, id)).toEqual(row);
		for (const bad of [
			{ ...wire, envelope: {} },
			{ ...wire, secretValue: 'unexpected' },
			{ ...wire, version: 2 },
			{ ...wire, expiresAt: 'invalid' },
			{ ...wire, oauthScopes: ['read', 'read'] },
			{ ...wire, schemaVersion: 2 },
			{ ...wire, status: 'deleted' },
		])
			expect(() => parseVaultRecord(bad, id)).toThrow('Invalid credential vault response.');
		expect(() => parseVaultRecord(wire, key)).toThrow('Invalid credential vault response.');
	});

	it('uses native same-origin project path, strict wire version and a stable idempotency key', async () => {
		const fetcher = vi.fn(
			async () =>
				new Response(JSON.stringify({ data: { ...row, schemaVersion: 1, deduplicated: false } }), {
					status: 201,
				}),
		);
		vi.stubGlobal('fetch', fetcher);
		const input = {
			credentialName: 'Vault fixture',
			provider: 'service-key',
			secretValue: 'synthetic secret',
			expiresInSeconds: 3600,
			oauthScopes: ['read'],
		};
		await expect(createVault('project_a', input, key)).resolves.toEqual(row);
		const call = fetcher.mock.calls[0] as unknown as [URL, RequestInit];
		expect(call[0].origin).toBe(window.location.origin);
		expect(call[0].pathname).toContain(
			'/api/v2/nrj8n/credential-vault-oauth-broker/project_a/vault',
		);
		expect(call[1]).toMatchObject({
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			method: 'POST',
			headers: { 'Idempotency-Key': key },
		});
		expect(JSON.parse(String(call[1].body))).toEqual({ schemaVersion: 1, credential: input });
		expect(vaultProgress('project_a', id)).toContain('/project_a/vault/' + id + '/progress');
		await expect(createVault('../other', input, key)).rejects.toThrow(
			'Invalid workspace or credential.',
		);
		await expect(
			createVault('project_a', { ...input, secretValue: '😃'.repeat(2049) }, key),
		).rejects.toThrow('Invalid credential details.');
		await expect(
			changeVault('project_a', id, { action: 'revoke', version: 0 }, key),
		).rejects.toThrow('Invalid credential update.');
		expect(fetcher).toHaveBeenCalledTimes(1);
	});

	it('rejects duplicate rows and authorization failures instead of showing an empty success', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn(
				async () =>
					new Response(JSON.stringify({ data: { schemaVersion: 1, items: [row, row] } }), {
						status: 200,
					}),
			),
		);
		await expect(listVault('project_a')).rejects.toThrow('Invalid credential vault response.');
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => new Response('{}', { status: 403 })),
		);
		await expect(listVault('project_a')).rejects.toThrow('403');
	});
});
