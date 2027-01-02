import { verifyFlagPolicy, type PolicyTrust } from './nrj8n-flag-sdk';

const encode = (bytes: Uint8Array) =>
	btoa(String.fromCharCode(...bytes))
		.replace(/=+$/, '')
		.replace(/\+/g, '-')
		.replace(/\//g, '_');
describe('Local signed feature flag policy', () => {
	it('checks Ed25519, exact tenant/subject/key and fail-closed expiry/invalidation', async () => {
		const pair = (await crypto.subtle.generateKey('Ed25519', true, [
			'sign',
			'verify',
		])) as CryptoKeyPair;
		const pub = await crypto.subtle.exportKey('spki', pair.publicKey),
			publicKey = encode(new Uint8Array(pub));
		const keyId = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', pub)), (b) =>
			b.toString(16).padStart(2, '0'),
		).join('');
		const policy = {
			tenantId: 't',
			actorId: 'a',
			key: 'flag',
			flagKey: 'flag',
			salt: 'salt',
			rolloutPercent: 100,
			version: 1,
			algorithm: 'murmur3-x86-32-v1',
			variants: [{ key: 'control', weightPercent: 100 }],
		};
		let now = 100000;
		const payload = encode(
			new TextEncoder().encode(
				JSON.stringify({
					protocol: 'nrj8n-flag-sdk-v1',
					keyId,
					issuedAtMs: now,
					expiresAtMs: now + 2000,
					policy,
				}),
			),
		);
		const signature = encode(
			new Uint8Array(
				await crypto.subtle.sign('Ed25519', pair.privateKey, new TextEncoder().encode(payload)),
			),
		);
		const trust: PolicyTrust = { tenantId: 't', actorId: 'a', flagKey: 'flag', keyId, publicKey },
			receipt = { actorId: 'a', keyId, publicKey, payload, signature };
		const verified = await verifyFlagPolicy(receipt, trust, () => now);
		expect(verified.evaluate()).toMatchObject({ enabled: true, variant: 'control' });
		await expect(
			verifyFlagPolicy(receipt, { ...trust, tenantId: 'wrong' }, () => now),
		).rejects.toThrow();
		await expect(
			verifyFlagPolicy({ ...receipt, signature: signature.slice(0, -2) + 'aa' }, trust, () => now),
		).rejects.toThrow();
		verified.invalidate();
		expect(verified.evaluate().enabled).toBe(false);
		const expiring = await verifyFlagPolicy(receipt, trust, () => now);
		now += 2000;
		expect(expiring.evaluate().enabled).toBe(false);
		await expect(verifyFlagPolicy(receipt, trust, () => now)).rejects.toThrow();
	});
});
