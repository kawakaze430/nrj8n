import { createPublicKey, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	REGION_CODES,
	validateRegionalTopology,
	geoDigest,
	type RegionalTopology,
	type RegionCode,
} from './r03-f36-regional-protocol';
import type { RegionalAuthority, RegionalAction } from './r03-f36-geo-replication';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Actions = z.enum(['configure', 'observe', 'route', 'write', 'replicate', 'read']);
const Region = z.enum(REGION_CODES);
const Topology = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		directoryId: Ref,
		epoch: z.number().int().min(1).max(2147483647),
		homeRegion: Region,
		activeRegions: z.array(Region).min(1).max(5),
		residencyRegions: z.array(Region).min(1).max(5),
		endpoints: z.record(Ref),
		maxLagMs: z.number().int().min(0).max(300000),
		policy: z.enum(['crdt-lww', 'home-region-wins']),
		metadataMultiwriter: z.boolean(),
	})
	.strict();
const Config = z
	.object({
		directories: z
			.array(
				z
					.object({
						tenantId: Ref,
						workspaceId: Ref,
						directoryId: Ref,
						profiles: z
							.array(z.object({ profileRef: Ref, topology: Topology }).strict())
							.min(1)
							.max(32),
						grants: z
							.array(
								z
									.object({
										actorId: Ref,
										action: Actions,
										allowDirectory: z.boolean().default(false),
										targets: z.array(Ref).max(100),
									})
									.strict(),
							)
							.max(200),
						keys: z
							.array(
								z
									.object({
										region: Region,
										keyId: Ref,
										purpose: z.enum(['health', 'fence', 'version']),
										edgeRef: Ref.nullable(),
										publicKeyPem: z.string().min(40).max(512),
										expiresAtMs: z.number().int().positive(),
									})
									.strict(),
							)
							.min(1)
							.max(100),
					})
					.strict(),
			)
			.min(1)
			.max(100),
	})
	.strict();
type Principal = { tenantId: string; actorId: string };
type Scope = { workspaceId: string; directoryId: string };
type Directory = z.infer<typeof Config>['directories'][number];
/** Native deployment-owned allowlist. Only an operator with environment access may
 * choose topology, relationships and trusted public keys. No private keys are accepted. */
export class ConfiguredRegionalAuthority implements RegionalAuthority {
	private readonly directories: Directory[];
	private readonly keyMap = new Map<string, KeyObject>();
	constructor(raw: string) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 256 * 1024)
			throw Error('Regional configuration unavailable.');
		const parsed = Config.parse(JSON.parse(raw) as unknown);
		const dirs = new Set<string>();
		for (const d of parsed.directories) {
			const id = geoDigest([d.tenantId, d.workspaceId, d.directoryId]);
			if (dirs.has(id)) throw Error('Duplicate regional directory config.');
			dirs.add(id);
			const profiles = new Set<string>();
			for (const p of d.profiles) {
				const t = validateRegionalTopology(p.topology);
				if (
					t.tenantId !== d.tenantId ||
					t.workspaceId !== d.workspaceId ||
					t.directoryId !== d.directoryId
				)
					throw Error('Regional configuration scope mismatch.');
				const profile = geoDigest([p.profileRef, t.epoch]);
				if (profiles.has(profile)) throw Error('Duplicate topology profile.');
				profiles.add(profile);
			}
			for (const k of d.keys) {
				if (
					(k.purpose === 'health') !== (k.edgeRef !== null) ||
					!k.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----')
				)
					throw Error('Invalid scoped regional verification key.');
				const idKey = geoDigest([id, k.region, k.keyId, k.purpose, k.edgeRef]);
				if (this.keyMap.has(idKey)) throw Error('Duplicate regional key scope.');
				const key = createPublicKey(k.publicKeyPem);
				if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519')
					throw Error('Regional keys must be Ed25519 public keys.');
				this.keyMap.set(idKey, key);
			}
		}
		this.directories = parsed.directories;
	}
	private directory(p: Principal, s: Scope) {
		return this.directories.find(
			(d) =>
				d.tenantId === p.tenantId &&
				d.workspaceId === s.workspaceId &&
				d.directoryId === s.directoryId,
		);
	}
	async authorize(
		p: Principal,
		s: Scope,
		action: RegionalAction,
		target?: string,
	): Promise<boolean> {
		const allowed =
			this.directory(p, s)?.grants.some(
				(g) =>
					g.actorId === p.actorId &&
					g.action === action &&
					(target === undefined ? g.allowDirectory : g.targets.includes(target)),
			) ?? false;
		return await Promise.resolve(allowed);
	}
	async resolveTopology(
		p: Principal,
		s: Scope,
		profileRef: string,
		epoch: number,
	): Promise<RegionalTopology | null> {
		return await Promise.resolve(
			this.directory(p, s)?.profiles.find(
				(profile) => profile.profileRef === profileRef && profile.topology.epoch === epoch,
			)?.topology ?? null,
		);
	}
	async resolveSigner(
		p: Principal,
		s: Scope,
		region: RegionCode,
		keyId: string,
		purpose: 'health' | 'fence' | 'version',
		edgeRef?: string,
	): Promise<KeyObject | null> {
		const d = this.directory(p, s);
		if (!d) return await Promise.resolve(null);
		const k = d.keys.find(
			(key) =>
				key.region === region &&
				key.keyId === keyId &&
				key.purpose === purpose &&
				key.edgeRef === (edgeRef ?? null),
		);
		if (!k || k.expiresAtMs <= Date.now()) return await Promise.resolve(null);
		const id = geoDigest([d.tenantId, d.workspaceId, d.directoryId]);
		return await Promise.resolve(
			this.keyMap.get(geoDigest([id, region, keyId, purpose, edgeRef ?? null])) ?? null,
		);
	}
}
