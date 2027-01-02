import { createHmac, timingSafeEqual } from 'node:crypto';

export type DeviceScope = {
	tenantId: string;
	actorId: string;
	sessionGeneration: number;
	snapshotId: string;
};
export type DeviceClaim = DeviceScope & { clientId: string; expiresAt: number };
const id = /^[a-zA-Z0-9_.:-]{1,128}$/;
const client = /^[a-f0-9]{48}$/;
const MAX_AGE = 24 * 60 * 60 * 1000;
function scopeValid(p: DeviceScope) {
	return (
		id.test(p.tenantId) &&
		id.test(p.actorId) &&
		id.test(p.snapshotId) &&
		Number.isSafeInteger(p.sessionGeneration) &&
		p.sessionGeneration >= 0
	);
}
function mac(key: Buffer, domain: string, payload: string) {
	if (key.length !== 32) throw new Error('Collaboration signing key unavailable.');
	return createHmac('sha256', key).update(domain).update('\0').update(payload).digest();
}
function binding(p: DeviceScope) {
	return [p.tenantId, p.actorId, p.sessionGeneration, p.snapshotId];
}
export function deriveDeviceId(key: Buffer, scope: DeviceScope, idempotencyKey: string) {
	if (!scopeValid(scope) || !idempotencyKey.trim() || Buffer.byteLength(idempotencyKey) > 255)
		throw new Error('Invalid collaboration device scope.');
	return mac(key, 'nrj8n-f22-device-id-v1', JSON.stringify([...binding(scope), idempotencyKey]))
		.toString('hex')
		.slice(0, 48);
}
export function signDevice(key: Buffer, scope: DeviceScope, clientId: string, now = Date.now()) {
	if (!scopeValid(scope) || !client.test(clientId) || !Number.isSafeInteger(now))
		throw new Error('Invalid collaboration device scope.');
	const encoded = Buffer.from(
		JSON.stringify([...binding(scope), clientId, now + MAX_AGE]),
	).toString('base64url');
	return encoded + '.' + mac(key, 'nrj8n-f22-device-token-v1', encoded).toString('base64url');
}
export function verifyDevice(
	key: Buffer,
	scope: DeviceScope,
	token: string,
	now = Date.now(),
): DeviceClaim | null {
	if (!scopeValid(scope) || !Number.isSafeInteger(now) || token.length > 2048) return null;
	const [encoded, signature, extra] = token.split('.');
	if (
		!encoded ||
		!signature ||
		extra !== undefined ||
		!/^[A-Za-z0-9_-]+$/.test(encoded) ||
		!/^[A-Za-z0-9_-]{43}$/.test(signature)
	)
		return null;
	try {
		const actual = Buffer.from(signature, 'base64url'),
			expected = mac(key, 'nrj8n-f22-device-token-v1', encoded);
		if (
			actual.length !== expected.length ||
			!timingSafeEqual(actual, expected) ||
			actual.toString('base64url') !== signature
		)
			return null;
		const decoded: unknown = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
		if (
			!Array.isArray(decoded) ||
			decoded.length !== 6 ||
			decoded.slice(0, 4).some((v, i) => v !== binding(scope)[i])
		)
			return null;
		const clientId: unknown = decoded[4],
			expiresAt: unknown = decoded[5];
		if (
			typeof clientId !== 'string' ||
			!client.test(clientId) ||
			typeof expiresAt !== 'number' ||
			!Number.isSafeInteger(expiresAt) ||
			expiresAt <= now ||
			expiresAt > now + MAX_AGE
		)
			return null;
		return { ...scope, clientId, expiresAt };
	} catch {
		return null;
	}
}
