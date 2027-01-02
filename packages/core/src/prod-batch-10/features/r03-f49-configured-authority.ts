import { createPublicKey, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	PROPOSED_TIER1_MATRIX,
	validateConnectorContract,
	connectorDigest,
	type Tier1Id,
	type ConnectorContract,
} from './r03-f49-connector-protocol';
import type { ConnectorAuthority, ConnectorAction } from './r03-f49-tier1-connectors';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Id = z.custom<Tier1Id>(
		(v) => typeof v === 'string' && PROPOSED_TIER1_MATRIX.some((r) => r.id === v),
	);
const Config = z
	.object({
		profiles: z
			.array(
				z
					.object({
						profileRef: Ref,
						contract: z
							.object({
								tenantId: Ref,
								workspaceId: Ref,
								connectionRef: Ref,
								connectorId: Id,
								apiVersion: Ref,
								contractRevision: Ref,
								suiteDigest: Digest,
								caseIds: z.array(Ref).min(3).max(100),
								credentialRef: Ref,
								keyScope: Ref,
							})
							.strict(),
					})
					.strict(),
			)
			.max(500),
		grants: z
			.array(
				z
					.object({
						tenantId: Ref,
						actorId: Ref,
						workspaceId: Ref,
						connectionRef: Ref,
						actions: z
							.array(z.enum(['configure', 'observe', 'read', 'reserve', 'nightly', 'deprecate']))
							.min(1)
							.max(6),
					})
					.strict(),
			)
			.max(2000),
		keys: z
			.array(
				z
					.object({
						tenantId: Ref,
						workspaceId: Ref,
						keyScope: Ref,
						keyId: Ref,
						pem: z.string().min(40).max(512),
						expiresAtMs: z.number().int().positive(),
						state: z.enum(['active', 'revoked']),
					})
					.strict(),
			)
			.max(500),
		cohorts: z
			.array(
				z
					.object({
						tenantId: Ref,
						workspaceId: Ref,
						entries: z.array(z.object({ connectorId: Id, connectionRef: Ref }).strict()).max(30),
					})
					.strict(),
			)
			.max(100),
	})
	.strict();
type P = { tenantId: string; actorId: string };
type Scope = { workspaceId: string; connectionRef: string };
/** Deployment-only relationship and certifier key registry. Native credential
 * relationship checks are injected from the authenticated host, not bypassed. */
export class ConfiguredConnectorAuthority implements ConnectorAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly credentialAllowed: (
			p: P,
			c: ConnectorContract,
			action: 'observe' | 'read' | 'reserve',
		) => Promise<boolean>,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 512 * 1024)
			throw Error('Tier-1 connector trust configuration unavailable.');
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const unique = (list: string[]) => {
			if (new Set(list).size !== list.length) throw Error('Ambiguous connector registry scope.');
		};
		unique(
			this.config.profiles.map((x) =>
				connectorDigest([
					x.contract.tenantId,
					x.contract.workspaceId,
					x.contract.connectionRef,
					x.profileRef,
				]),
			),
		);
		unique(
			this.config.keys.map((x) =>
				connectorDigest([x.tenantId, x.workspaceId, x.keyScope, x.keyId]),
			),
		);
		unique(this.config.cohorts.map((x) => connectorDigest([x.tenantId, x.workspaceId])));
		for (const p of this.config.profiles) {
			validateConnectorContract(p.contract);
			if (p.contract.connectionRef !== p.contract.connectorId + ':' + p.contract.credentialRef)
				throw Error('Connector reference must bind exact native credential identity.');
		}
		for (const k of this.config.keys) {
			if (!k.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
				throw Error('Connector key must be public SPKI PEM.');
			const publicKey = createPublicKey(k.pem);
			if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519')
				throw Error('Connector certifier requires Ed25519 public keys.');
			this.keys.set(connectorDigest([k.tenantId, k.workspaceId, k.keyScope, k.keyId]), publicKey);
		}
		for (const c of this.config.cohorts) {
			unique(c.entries.map((e) => e.connectorId));
			unique(c.entries.map((e) => e.connectionRef));
		}
	}
	async authorize(p: P, s: Scope, action: ConnectorAction): Promise<boolean> {
		return await Promise.resolve(
			this.config.grants.some(
				(g) =>
					g.tenantId === p.tenantId &&
					g.actorId === p.actorId &&
					g.workspaceId === s.workspaceId &&
					g.connectionRef === s.connectionRef &&
					g.actions.includes(action),
			),
		);
	}
	async resolveContract(
		p: P,
		s: Scope,
		id: Tier1Id,
		profileRef: string,
	): Promise<ConnectorContract | null> {
		return await Promise.resolve(
			this.config.profiles.find(
				(x) =>
					x.profileRef === profileRef &&
					x.contract.tenantId === p.tenantId &&
					x.contract.workspaceId === s.workspaceId &&
					x.contract.connectionRef === s.connectionRef &&
					x.contract.connectorId === id,
			)?.contract ?? null,
		);
	}
	async resolveSigner(p: P, c: ConnectorContract, keyId: string): Promise<KeyObject | null> {
		if (p.tenantId !== c.tenantId) return await Promise.resolve(null);
		const k = this.config.keys.find(
			(x) =>
				x.tenantId === c.tenantId &&
				x.workspaceId === c.workspaceId &&
				x.keyScope === c.keyScope &&
				x.keyId === keyId,
		);
		return await Promise.resolve(
			k && k.state === 'active' && k.expiresAtMs > Date.now()
				? (this.keys.get(connectorDigest([k.tenantId, k.workspaceId, k.keyScope, k.keyId])) ?? null)
				: null,
		);
	}
	async authorizeCredential(p: P, c: ConnectorContract, action: 'observe' | 'read' | 'reserve') {
		if (p.tenantId !== c.tenantId) return false;
		// A replaced profile does not silently authorize an old credential.
		if (!this.config.profiles.some((p) => connectorDigest(p.contract) === connectorDigest(c)))
			return false;
		return await this.credentialAllowed(p, c, action);
	}
	async resolveNightlyCohort(p: P, workspaceId: string) {
		return await Promise.resolve(
			this.config.cohorts.find((c) => c.tenantId === p.tenantId && c.workspaceId === workspaceId)
				?.entries ?? null,
		);
	}
}
