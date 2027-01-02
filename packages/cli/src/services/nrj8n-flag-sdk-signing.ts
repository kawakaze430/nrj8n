import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { FeatureFlagError } from 'n8n-core';
import type { Nrj8nLocalRolloutPolicy } from 'n8n-workflow';

const unavailable = () =>
	new FeatureFlagError(503, 'FLAG_SDK_UNAVAILABLE', 'Signed rollout SDK unavailable.');
export function signFlagPolicy(
	policy: Nrj8nLocalRolloutPolicy,
	privatePem: string,
	publicPem: string,
	now = Date.now(),
) {
	try {
		const privateKey = createPrivateKey(privatePem),
			publicKey = createPublicKey(publicPem);
		if (
			privateKey.asymmetricKeyType !== 'ed25519' ||
			publicKey.asymmetricKeyType !== 'ed25519' ||
			!Number.isSafeInteger(now)
		)
			throw unavailable();
		const pub = publicKey.export({ type: 'spki', format: 'der' });
		if (!createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).equals(pub))
			throw unavailable();
		const keyId = createHash('sha256').update(pub).digest('hex');
		const payload = Buffer.from(
			JSON.stringify({
				protocol: 'nrj8n-flag-sdk-v1',
				keyId,
				issuedAtMs: now,
				expiresAtMs: now + 2000,
				policy,
			}),
		).toString('base64url');
		const signature = sign(null, Buffer.from(payload, 'utf8'), privateKey).toString('base64url');
		return { payload, signature, keyId, publicKey: pub.toString('base64url') };
	} catch {
		throw unavailable();
	}
}
export function configuredFlagPolicy(policy: Nrj8nLocalRolloutPolicy) {
	const privateKey = process.env.NRJ8N_F25_SDK_PRIVATE_B64,
		publicKey = process.env.NRJ8N_F25_SDK_PUBLIC_B64;
	if (
		!privateKey ||
		!publicKey ||
		privateKey.length > 4096 ||
		publicKey.length > 4096 ||
		!/^[A-Za-z0-9+/]+={0,2}$/.test(privateKey) ||
		!/^[A-Za-z0-9+/]+={0,2}$/.test(publicKey)
	)
		throw unavailable();
	return signFlagPolicy(
		policy,
		Buffer.from(privateKey, 'base64').toString('utf8'),
		Buffer.from(publicKey, 'base64').toString('utf8'),
	);
}
