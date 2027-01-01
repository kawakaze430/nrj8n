import { createHash, sign, verify, timingSafeEqual, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

export const CAPABILITY_AUDIENCE = 'nrj8n.step-broker.v1';
export const MAX_CAPABILITY_TTL_SECONDS = 300;
const allowed = new Set([
	'gmail:draft_only',
	'stripe:read_only',
	'slack:post_alert',
	'crm:read_contact',
	's3:put_artifact',
]);
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const hex = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
export type CapabilityContext = {
	tenantId: string;
	actorId: string;
	workflowId: string;
	executionId: string;
	stepId: string;
	nodeId: string;
	credentialRef: string;
	action: string;
	inputDigest: string;
};
export type CapabilityClaims = CapabilityContext & {
	audience: typeof CAPABILITY_AUDIENCE;
	version: 1;
	jti: string;
	issuedAtMs: number;
	expiresAtMs: number;
	vaultKeyId: string;
	policyRevision: string;
	signerKeyId: string;
};
export const capabilityHash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
export const tokenDigest = (token: string) =>
	createHash('sha256').update(token, 'utf8').digest('hex');
export function allowedCapabilityAction(v: unknown) {
	return typeof v === 'string' && allowed.has(v);
}
const contextKeys = [
	'tenantId',
	'actorId',
	'workflowId',
	'executionId',
	'stepId',
	'nodeId',
	'credentialRef',
	'action',
	'inputDigest',
] as const;
const claimKeys = [
	...contextKeys,
	'audience',
	'version',
	'jti',
	'issuedAtMs',
	'expiresAtMs',
	'vaultKeyId',
	'policyRevision',
	'signerKeyId',
];
function validContext(c: CapabilityContext) {
	return (
		[c.tenantId, c.actorId, c.workflowId, c.executionId, c.stepId, c.nodeId, c.credentialRef].every(
			ref,
		) &&
		allowedCapabilityAction(c.action) &&
		hex(c.inputDigest)
	);
}
function validateClaims(c: CapabilityClaims) {
	if (
		!c ||
		typeof c !== 'object' ||
		Array.isArray(c) ||
		Object.keys(c).sort().join(',') !== [...claimKeys].sort().join(',') ||
		!validContext(c) ||
		c.audience !== CAPABILITY_AUDIENCE ||
		c.version !== 1 ||
		!hex(c.jti) ||
		![c.vaultKeyId, c.policyRevision, c.signerKeyId].every(ref) ||
		!Number.isSafeInteger(c.issuedAtMs) ||
		!Number.isSafeInteger(c.expiresAtMs) ||
		c.issuedAtMs < 1 ||
		c.expiresAtMs <= c.issuedAtMs ||
		c.expiresAtMs - c.issuedAtMs > MAX_CAPABILITY_TTL_SECONDS * 1000
	)
		throw new TypeError('Invalid capability claims.');
}
function bytes(claims: CapabilityClaims) {
	return Buffer.from('nrj8n-f43-capability-v1\n' + canonicalNrj8nJson(claims), 'utf8');
}
function decode(part: string) {
	if (!/^[A-Za-z0-9_-]+$/.test(part)) throw new TypeError('Invalid capability encoding.');
	const b = Buffer.from(part, 'base64url');
	if (b.toString('base64url') !== part) throw new TypeError('Noncanonical capability encoding.');
	return b;
}
export function signStepCapabilityToken(claims: CapabilityClaims, key: KeyObject) {
	validateClaims(claims);
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw new TypeError('Invalid capability signing key.');
	return (
		Buffer.from(canonicalNrj8nJson(claims), 'utf8').toString('base64url') +
		'.' +
		sign(null, bytes(claims), key).toString('base64url')
	);
}
/** Parsing is untrusted; callers may only use it to identify tenant-bound
 * signer after checking the independently authenticated context. */
export function parseStepCapabilityToken(token: string) {
	if (typeof token !== 'string' || token.length > 8192)
		throw new TypeError('Invalid capability length.');
	const parts = token.split('.');
	if (parts.length !== 2) throw new TypeError('Invalid capability structure.');
	const text = decode(parts[0]).toString('utf8'),
		claims = JSON.parse(text) as CapabilityClaims,
		signature = decode(parts[1]);
	validateClaims(claims);
	if (canonicalNrj8nJson(claims) !== text || signature.length !== 64)
		throw new TypeError('Invalid capability encoding.');
	return { claims, signature };
}
export function verifyStepCapabilityToken(
	token: string,
	expected: CapabilityContext,
	nowMs: number,
	key: KeyObject,
) {
	const { claims, signature } = parseStepCapabilityToken(token);
	if (
		!validContext(expected) ||
		contextKeys.some((k) => claims[k] !== expected[k]) ||
		!Number.isSafeInteger(nowMs) ||
		nowMs < claims.issuedAtMs ||
		nowMs >= claims.expiresAtMs ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, bytes(claims), key, signature)
	)
		throw new TypeError('Capability scope, time or signature denied.');
	return claims;
}
export function sameTokenDigest(a: string, b: string) {
	return hex(a) && hex(b) && timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}
