import { evaluateNrj8nLocalRollout, type Nrj8nLocalRolloutPolicy } from 'n8n-workflow';

export type SignedFlagPolicy = {
	payload: string;
	signature: string;
	keyId: string;
	publicKey: string;
	actorId: string;
};
export type PolicyTrust = {
	tenantId: string;
	actorId: string;
	flagKey: string;
	keyId: string;
	publicKey: string;
};
const disabled = () => ({
	enabled: false,
	variant: null,
	version: null,
	reason: 'expired_or_unavailable',
});
function bytes(encoded: string, max: number) {
	if (!/^[A-Za-z0-9_-]+$/.test(encoded) || encoded.length > max)
		throw new Error('Invalid signed flag encoding.');
	const binary = atob(
		encoded
			.replace(/-/g, '+')
			.replace(/_/g, '/')
			.padEnd(Math.ceil(encoded.length / 4) * 4, '='),
	);
	const data = Uint8Array.from(binary, (c) => c.charCodeAt(0));
	if (btoa(binary).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_') !== encoded)
		throw new Error('Noncanonical flag encoding.');
	return data;
}
const hex = (buf: ArrayBuffer) =>
	Array.from(new Uint8Array(buf), (v) => v.toString(16).padStart(2, '0')).join('');
/** A verified local policy is intentionally short-lived. Never use it for access control.
 * A disconnected or expired snapshot fails closed, even if it previously enabled a feature. */
export async function verifyFlagPolicy(
	receipt: SignedFlagPolicy,
	trust: PolicyTrust,
	clock: () => number = Date.now,
) {
	if (
		receipt.keyId !== trust.keyId ||
		receipt.publicKey !== trust.publicKey ||
		receipt.actorId !== trust.actorId
	)
		throw new Error('Flag signing identity changed.');
	const publicBytes = bytes(receipt.publicKey, 512);
	if (
		hex(await crypto.subtle.digest('SHA-256', publicBytes.buffer as ArrayBuffer)) !== receipt.keyId
	)
		throw new Error('Flag signing key mismatch.');
	const publicKey = await crypto.subtle.importKey(
		'spki',
		publicBytes.buffer as ArrayBuffer,
		{ name: 'Ed25519' },
		false,
		['verify'],
	);
	if (
		!(await crypto.subtle.verify(
			'Ed25519',
			publicKey,
			bytes(receipt.signature, 128).buffer as ArrayBuffer,
			new TextEncoder().encode(receipt.payload).buffer as ArrayBuffer,
		))
	)
		throw new Error('Invalid flag policy signature.');
	const data = JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(bytes(receipt.payload, 16384)),
	) as {
		protocol: string;
		keyId: string;
		issuedAtMs: number;
		expiresAtMs: number;
		policy: Nrj8nLocalRolloutPolicy;
	};
	const now = clock();
	if (
		data.protocol !== 'nrj8n-flag-sdk-v1' ||
		data.keyId !== trust.keyId ||
		!Number.isSafeInteger(data.issuedAtMs) ||
		!Number.isSafeInteger(data.expiresAtMs) ||
		data.issuedAtMs > now + 1000 ||
		data.expiresAtMs - data.issuedAtMs !== 2000 ||
		data.expiresAtMs <= now ||
		data.policy?.tenantId !== trust.tenantId ||
		data.policy?.actorId !== trust.actorId ||
		data.policy?.flagKey !== trust.flagKey
	)
		throw new Error('Expired or wrongly scoped flag policy.');
	evaluateNrj8nLocalRollout(data.policy);
	const verified = structuredClone(data.policy),
		expiresAt = data.expiresAtMs,
		issuedAt = data.issuedAtMs;
	let available = true;
	return {
		expiresAt,
		invalidate() {
			available = false;
		},
		evaluate() {
			const current = clock();
			if (
				!available ||
				(typeof navigator !== 'undefined' && navigator.onLine === false) ||
				current >= expiresAt ||
				current < issuedAt - 1000
			)
				return disabled();
			const result = evaluateNrj8nLocalRollout(verified);
			return { ...result, reason: result.enabled ? 'assigned' : 'outside_rollout' };
		},
	};
}
