import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

export const FEDERATION_CAPABILITIES = [
	'catalog:read',
	'dataset:subscribe',
	'workflow:invoke-readonly',
	'schema:negotiate',
	'billing:metered-settlement',
] as const;
export type FederationCapability = (typeof FEDERATION_CAPABILITIES)[number];
export interface CapabilityOffer {
	capability: FederationCapability;
	versions: number[];
	maxUnits: number;
}
export interface FederationListing {
	ownerTenantId: string;
	workspaceId: string;
	listingId: string;
	revision: number;
	title: string;
	summary: string;
	schemaDigest: string;
	resourceRef: string;
	pricingRef: string | null;
	allowedPartnerTenantIds: string[];
	capabilities: CapabilityOffer[];
	issuedAtMs: number;
	expiresAtMs: number;
	keyId: string;
}
export interface FederationAcceptance {
	ownerTenantId: string;
	partnerTenantId: string;
	partnerWorkspaceId: string;
	listingId: string;
	listingDigest: string;
	nonce: string;
	capabilities: CapabilityOffer[];
	issuedAtMs: number;
	expiresAtMs: number;
	keyId: string;
}
export type NegotiatedCapability = {
	capability: FederationCapability;
	version: 1;
	maxUnits: number;
};
export interface FederationApproval {
	tenantId: string;
	workspaceId: string;
	actorId: string;
	decisionId: string;
	purpose: 'publish-listing' | 'accept-link' | 'request-access';
	bindingDigest: string;
	issuedAtMs: number;
	expiresAtMs: number;
	keyId: string;
}
export interface FederationAccessRequest {
	linkId: string;
	capability: FederationCapability;
	units: number;
	inputDigest: string;
	operationRef: string;
}
export type SignedFederation<T> = { body: T; signature: string };
export class FederationProtocolError extends Error {}
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const exact = (v: unknown, keys: string) =>
	!!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === keys;
const integer = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const text = (v: unknown, max: number): v is string =>
	typeof v === 'string' &&
	v.length >= 1 &&
	v.length <= max &&
	Array.from(v).every((c) => {
		const code = c.charCodeAt(0);
		return code >= 32 && code !== 127;
	});
const cap = (v: unknown): v is FederationCapability =>
	typeof v === 'string' && FEDERATION_CAPABILITIES.includes(v as FederationCapability);
export const federationDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
function dataFor(purpose: string, body: unknown) {
	return Buffer.from(canonicalNrj8nJson([purpose, body]), 'utf8');
}
function signature(purpose: string, body: unknown, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw new FederationProtocolError('Federation signing key must be Ed25519.');
	return sign(null, dataFor(purpose, body), key).toString('hex');
}
function verified(purpose: string, body: unknown, sig: string, key: KeyObject) {
	if (
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		typeof sig !== 'string' ||
		!/^[a-f0-9]{128}$/.test(sig) ||
		!verify(null, dataFor(purpose, body), key, Buffer.from(sig, 'hex'))
	)
		throw new FederationProtocolError('Invalid federation signature.');
}
function time(issued: number, expires: number, now: number, maxLifetime: number) {
	if (
		!integer(now, 1, Number.MAX_SAFE_INTEGER) ||
		!integer(issued, 1, Number.MAX_SAFE_INTEGER) ||
		!integer(expires, 1, Number.MAX_SAFE_INTEGER) ||
		issued > now + 5000 ||
		expires <= now ||
		expires <= issued ||
		expires - issued > maxLifetime
	)
		throw new FederationProtocolError('Federation evidence expired or not current.');
}
export function validateCapabilityOffers(items: CapabilityOffer[]) {
	if (!Array.isArray(items) || items.length < 1 || items.length > 5)
		throw new FederationProtocolError('Invalid capability set.');
	const found = new Set<FederationCapability>();
	for (const v of items) {
		if (
			!exact(v, 'capability,maxUnits,versions') ||
			!cap(v.capability) ||
			found.has(v.capability) ||
			!integer(v.maxUnits, 1, 10000) ||
			!Array.isArray(v.versions) ||
			v.versions.length < 1 ||
			v.versions.length > 8 ||
			v.versions.some((n) => !integer(n, 1, 1000)) ||
			new Set(v.versions).size !== v.versions.length
		)
			throw new FederationProtocolError('Duplicate, unknown or invalid versioned capability.');
		found.add(v.capability);
	}
	return items;
}
export function negotiateFederationCapabilities(
	offered: CapabilityOffer[],
	requested: CapabilityOffer[],
): NegotiatedCapability[] {
	validateCapabilityOffers(offered);
	validateCapabilityOffers(requested);
	const accepted: NegotiatedCapability[] = [];
	for (const r of requested) {
		const o = offered.find((x) => x.capability === r.capability);
		if (o?.versions.includes(1) && r.versions.includes(1))
			accepted.push({
				capability: r.capability,
				version: 1,
				maxUnits: Math.min(o.maxUnits, r.maxUnits),
			});
	}
	if (accepted.length === 0)
		throw new FederationProtocolError('No locally implemented capability version in common.');
	return accepted.sort((a, b) =>
		a.capability < b.capability ? -1 : a.capability > b.capability ? 1 : 0,
	);
}
export function validateFederationListing(l: FederationListing, now: number) {
	if (
		!exact(
			l,
			'allowedPartnerTenantIds,capabilities,expiresAtMs,issuedAtMs,keyId,listingId,ownerTenantId,pricingRef,resourceRef,revision,schemaDigest,summary,title,workspaceId',
		) ||
		![l.ownerTenantId, l.workspaceId, l.listingId, l.resourceRef, l.keyId].every(ref) ||
		!integer(l.revision, 1, 2147483647) ||
		!text(l.title, 128) ||
		!text(l.summary, 1024) ||
		!digest(l.schemaDigest) ||
		!(l.pricingRef === null || ref(l.pricingRef)) ||
		!Array.isArray(l.allowedPartnerTenantIds) ||
		l.allowedPartnerTenantIds.length < 1 ||
		l.allowedPartnerTenantIds.length > 100 ||
		!l.allowedPartnerTenantIds.every(ref) ||
		l.allowedPartnerTenantIds.includes(l.ownerTenantId) ||
		new Set(l.allowedPartnerTenantIds).size !== l.allowedPartnerTenantIds.length
	)
		throw new FederationProtocolError('Invalid exact publisher listing.');
	validateCapabilityOffers(l.capabilities);
	if (
		l.capabilities.some((c) => c.capability === 'billing:metered-settlement') &&
		l.pricingRef === null
	)
		throw new FederationProtocolError('Metered settlement needs an authoritative price reference.');
	time(l.issuedAtMs, l.expiresAtMs, now, 30 * 86400000);
	return l;
}
export function signFederationListing(body: FederationListing, key: KeyObject) {
	return signature('f37-listing-v1', body, key);
}
export function verifyFederationListing(
	s: SignedFederation<FederationListing>,
	now: number,
	key: KeyObject,
) {
	validateFederationListing(s.body, now);
	verified('f37-listing-v1', s.body, s.signature, key);
	return s.body;
}
export function signFederationAcceptance(body: FederationAcceptance, key: KeyObject) {
	return signature('f37-acceptance-v1', body, key);
}
export function verifyFederationAcceptance(
	s: SignedFederation<FederationAcceptance>,
	listing: FederationListing,
	now: number,
	key: KeyObject,
) {
	const a = s.body;
	if (
		!exact(
			a,
			'capabilities,expiresAtMs,issuedAtMs,keyId,listingDigest,listingId,nonce,ownerTenantId,partnerTenantId,partnerWorkspaceId',
		) ||
		![a.ownerTenantId, a.partnerTenantId, a.partnerWorkspaceId, a.listingId, a.keyId].every(ref) ||
		!digest(a.nonce) ||
		a.ownerTenantId !== listing.ownerTenantId ||
		a.listingId !== listing.listingId ||
		a.listingDigest !== federationDigest(listing) ||
		a.partnerTenantId === a.ownerTenantId ||
		!listing.allowedPartnerTenantIds.includes(a.partnerTenantId) ||
		a.expiresAtMs > listing.expiresAtMs
	)
		throw new FederationProtocolError('Partner acceptance does not match publisher consent.');
	time(a.issuedAtMs, a.expiresAtMs, now, 24 * 3600000);
	verified('f37-acceptance-v1', a, s.signature, key);
	return negotiateFederationCapabilities(listing.capabilities, a.capabilities);
}
export function signFederationApproval(body: FederationApproval, key: KeyObject) {
	return signature('f37-approval-v1', body, key);
}
export function verifyFederationApproval(
	s: SignedFederation<FederationApproval>,
	expected: Pick<
		FederationApproval,
		'tenantId' | 'workspaceId' | 'actorId' | 'purpose' | 'bindingDigest'
	>,
	now: number,
	key: KeyObject,
) {
	const a = s.body;
	if (
		!exact(
			a,
			'actorId,bindingDigest,decisionId,expiresAtMs,issuedAtMs,keyId,purpose,tenantId,workspaceId',
		) ||
		![a.tenantId, a.workspaceId, a.actorId, a.decisionId, a.keyId].every(ref) ||
		!digest(a.bindingDigest) ||
		a.tenantId !== expected.tenantId ||
		a.workspaceId !== expected.workspaceId ||
		a.actorId !== expected.actorId ||
		a.purpose !== expected.purpose ||
		a.bindingDigest !== expected.bindingDigest
	)
		throw new FederationProtocolError(
			'Approval is not bound to exact tenant, actor, workspace and action.',
		);
	time(a.issuedAtMs, a.expiresAtMs, now, 3600000);
	verified('f37-approval-v1', a, s.signature, key);
	return a;
}
export function validateFederationAccessRequest(r: FederationAccessRequest) {
	if (
		!exact(r, 'capability,inputDigest,linkId,operationRef,units') ||
		!ref(r.linkId) ||
		!ref(r.operationRef) ||
		!cap(r.capability) ||
		!digest(r.inputDigest) ||
		!integer(r.units, 1, 10000)
	)
		throw new FederationProtocolError('Invalid exact access request.');
	return r;
}
export function negotiateAccess(r: FederationAccessRequest, capabilities: NegotiatedCapability[]) {
	validateFederationAccessRequest(r);
	const accepted = capabilities.find((c) => c.capability === r.capability);
	if (!accepted || r.units > accepted.maxUnits)
		throw new FederationProtocolError('Operation exceeds negotiated capability or unit limit.');
	return accepted;
}
export function safeFederationCatalog(l: FederationListing) {
	return {
		listingId: l.listingId,
		ownerTenantId: l.ownerTenantId,
		revision: l.revision,
		title: l.title,
		summary: l.summary,
		schemaDigest: l.schemaDigest,
		listingDigest: federationDigest(l),
		expiresAtMs: l.expiresAtMs,
	};
}
