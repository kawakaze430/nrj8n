import { createPublicKey, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	federationDigest,
	type FederationListing,
	type FederationAcceptance,
	type FederationAccessRequest,
} from './r03-f37-federation-protocol';
import type { FederationAuthority } from './r03-f37-federated-sharing';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Time = z.number().int().positive(),
	State = z.enum(['active', 'revoked', 'unavailable']);
const Config = z
	.object({
		grants: z
			.array(
				z
					.object({
						tenantId: Ref,
						actorId: Ref,
						ownerTenantId: Ref,
						listingId: Ref,
						partnerTenantId: Ref.nullable(),
						action: z.enum([
							'publish',
							'catalog',
							'accept',
							'read-link',
							'revoke',
							'request-access',
							'consume-access',
						]),
					})
					.strict(),
			)
			.max(1000),
		keys: z
			.array(
				z
					.object({
						tenantId: Ref,
						workspaceId: Ref,
						keyId: Ref,
						purpose: z.enum(['publisher', 'partner', 'approval']),
						state: State,
						expiresAtMs: Time,
						publicKeyPem: z.string().min(40).max(512),
					})
					.strict(),
			)
			.max(500),
		consents: z
			.array(
				z
					.object({
						tenantId: Ref,
						workspaceId: Ref,
						decisionId: Ref,
						bindingDigest: Digest,
						state: State,
						expiresAtMs: Time,
					})
					.strict(),
			)
			.max(1000),
		access: z
			.array(
				z
					.object({
						ownerTenantId: Ref,
						partnerTenantId: Ref,
						grantRef: Ref,
						bindingDigest: Digest,
						state: State,
						expiresAtMs: Time,
					})
					.strict(),
			)
			.max(1000),
	})
	.strict();
type Principal = { tenantId: string; actorId: string };
type Scope = { ownerTenantId: string; listingId: string };
/** Explicit deployment-provided R08/R22 trust integration boundary. This
 * static adapter accepts only pre-provisioned, exact bindings; production
 * operators must synchronize revocations and use native live authorities. */
export class ConfiguredFederationAuthority implements FederationAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<string, KeyObject>();
	constructor(raw: string) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 512 * 1024)
			throw Error('Federation deployment configuration unavailable.');
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const unique = (items: string[]) => {
			if (new Set(items).size !== items.length)
				throw Error('Duplicate federation authority scope.');
		};
		unique(this.config.grants.map((g) => federationDigest(g)));
		unique(
			this.config.consents.map((c) => federationDigest([c.tenantId, c.workspaceId, c.decisionId])),
		);
		unique(this.config.access.map((a) => federationDigest([a.grantRef, a.bindingDigest])));
		unique(
			this.config.keys.map((k) =>
				federationDigest([k.tenantId, k.workspaceId, k.keyId, k.purpose]),
			),
		);
		for (const k of this.config.keys) {
			if (!k.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----'))
				throw Error('Federation authority must supply public keys only.');
			const key = createPublicKey(k.publicKeyPem);
			if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519')
				throw Error('Federation requires Ed25519 public keys.');
			this.keys.set(federationDigest([k.tenantId, k.workspaceId, k.keyId, k.purpose]), key);
		}
	}
	async authorize(
		p: Principal,
		s: Scope,
		action: Parameters<FederationAuthority['authorize']>[2],
		partnerTenantId?: string,
	): Promise<boolean> {
		return await Promise.resolve(
			this.config.grants.some(
				(g) =>
					g.tenantId === p.tenantId &&
					g.actorId === p.actorId &&
					g.ownerTenantId === s.ownerTenantId &&
					g.listingId === s.listingId &&
					g.action === action &&
					g.partnerTenantId === (partnerTenantId ?? null),
			),
		);
	}
	async resolveSigner(
		tenantId: string,
		workspaceId: string,
		keyId: string,
		purpose: 'publisher' | 'partner' | 'approval',
	): ReturnType<FederationAuthority['resolveSigner']> {
		const k = this.config.keys.find(
			(r) =>
				r.tenantId === tenantId &&
				r.workspaceId === workspaceId &&
				r.keyId === keyId &&
				r.purpose === purpose,
		);
		if (!k || k.state === 'revoked' || k.expiresAtMs <= Date.now())
			return await Promise.resolve({ state: 'denied' });
		if (k.state === 'unavailable') return await Promise.resolve({ state: 'unavailable' });
		const key = this.keys.get(federationDigest([tenantId, workspaceId, keyId, purpose]));
		return await Promise.resolve(key ? { state: 'key', key } : { state: 'denied' });
	}
	async checkApproval(
		tenantId: string,
		workspaceId: string,
		decisionId: string,
		bindingDigest: string,
	): ReturnType<FederationAuthority['checkApproval']> {
		const c = this.config.consents.find(
			(r) =>
				r.tenantId === tenantId &&
				r.workspaceId === workspaceId &&
				r.decisionId === decisionId &&
				r.bindingDigest === bindingDigest,
		);
		return await Promise.resolve(
			!c || c.state === 'revoked' || c.expiresAtMs <= Date.now()
				? 'revoked'
				: c.state === 'unavailable'
					? 'unavailable'
					: 'valid',
		);
	}
	async resolveAccessGrant(
		p: Principal,
		listing: FederationListing,
		acceptance: FederationAcceptance,
		_request: FederationAccessRequest,
		bindingDigest: string,
	): ReturnType<FederationAuthority['resolveAccessGrant']> {
		const a = this.config.access.find(
			(g) =>
				g.ownerTenantId === listing.ownerTenantId &&
				g.partnerTenantId === p.tenantId &&
				g.partnerTenantId === acceptance.partnerTenantId &&
				g.bindingDigest === bindingDigest,
		);
		if (!a || a.state === 'revoked' || a.expiresAtMs <= Date.now())
			return await Promise.resolve({ state: 'denied' });
		if (a.state === 'unavailable') return await Promise.resolve({ state: 'unavailable' });
		return await Promise.resolve({
			state: 'allowed',
			grantRef: a.grantRef,
			expiresAtMs: a.expiresAtMs,
		});
	}
	async verifyAccessGrant(
		grantRef: string,
		bindingDigest: string,
	): ReturnType<FederationAuthority['verifyAccessGrant']> {
		const a = this.config.access.find(
			(g) => g.grantRef === grantRef && g.bindingDigest === bindingDigest,
		);
		return await Promise.resolve(
			!a || a.state === 'revoked' || a.expiresAtMs <= Date.now()
				? 'revoked'
				: a.state === 'unavailable'
					? 'unavailable'
					: 'valid',
		);
	}
}
