import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export class RegionalProtocolError extends Error {}
export const REGION_CODES = [
	'us-east-1',
	'us-west-2',
	'eu-central-1',
	'ap-south-1',
	'ap-northeast-1',
] as const;
export type RegionCode = (typeof REGION_CODES)[number];
export type ConflictPolicy = 'crdt-lww' | 'home-region-wins';
export interface RegionalTopology {
	tenantId: string;
	workspaceId: string;
	directoryId: string;
	epoch: number;
	homeRegion: RegionCode;
	activeRegions: RegionCode[];
	residencyRegions: RegionCode[];
	endpoints: Partial<Record<RegionCode, string>>;
	maxLagMs: number;
	policy: ConflictPolicy;
	metadataMultiwriter: boolean;
}
const ref = /^[A-Za-z0-9_.:/-]{1,160}$/;
const validRef = (v: unknown): v is string => typeof v === 'string' && ref.test(v);
export const geoDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
const region = (v: unknown): v is RegionCode =>
	typeof v === 'string' && REGION_CODES.includes(v as RegionCode);
const exact = (v: unknown, k: string) =>
	!!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === k;
const safeInt = (v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
export function validateRegionTopology(
	home: RegionCode,
	active: readonly RegionCode[],
): RegionCode[] {
	if (
		!region(home) ||
		!Array.isArray(active) ||
		active.length < 1 ||
		active.length > REGION_CODES.length ||
		active.some((r) => !region(r)) ||
		new Set(active).size !== active.length ||
		!active.includes(home)
	)
		throw new RegionalProtocolError('Invalid regional topology.');
	return Array.from<RegionCode>(active).sort();
}
export function validateRegionalTopology(t: RegionalTopology) {
	if (
		!exact(
			t,
			'activeRegions,directoryId,endpoints,epoch,homeRegion,maxLagMs,metadataMultiwriter,policy,residencyRegions,tenantId,workspaceId',
		) ||
		![t.tenantId, t.workspaceId, t.directoryId].every(
			(v) => typeof v === 'string' && ref.test(v),
		) ||
		!safeInt(t.epoch, 1) ||
		!safeInt(t.maxLagMs, 0, 300000) ||
		!['crdt-lww', 'home-region-wins'].includes(t.policy) ||
		typeof t.metadataMultiwriter !== 'boolean'
	)
		throw new RegionalProtocolError('Invalid exact regional topology.');
	const active = validateRegionTopology(t.homeRegion, t.activeRegions);
	if (
		active.join(',') !== t.activeRegions.join(',') ||
		!Array.isArray(t.residencyRegions) ||
		new Set(t.residencyRegions).size !== t.residencyRegions.length ||
		t.residencyRegions.some((r) => !region(r)) ||
		!active.every((r) => t.residencyRegions.includes(r)) ||
		!t.endpoints ||
		typeof t.endpoints !== 'object' ||
		Array.isArray(t.endpoints) ||
		Object.keys(t.endpoints).sort().join(',') !== active.join(',') ||
		active.some((r) => typeof t.endpoints[r] !== 'string' || !ref.test(t.endpoints[r]!))
	)
		throw new RegionalProtocolError('Topology residency or endpoint scope mismatch.');
	return t;
}
function signBytes(v: unknown, purpose: string, k: KeyObject) {
	if (k.type !== 'private' || k.asymmetricKeyType !== 'ed25519')
		throw new RegionalProtocolError('Invalid regional signing key.');
	return sign(null, Buffer.from(canonicalNrj8nJson([purpose, v])), k).toString('hex');
}
function verifyBytes(v: unknown, purpose: string, sig: string, k: KeyObject) {
	if (
		k.type !== 'public' ||
		k.asymmetricKeyType !== 'ed25519' ||
		!/^[a-f0-9]{128}$/.test(sig) ||
		!verify(null, Buffer.from(canonicalNrj8nJson([purpose, v])), k, Buffer.from(sig, 'hex'))
	)
		throw new RegionalProtocolError('Invalid regional attestation signature.');
}
export interface RegionalHealth {
	topologyDigest: string;
	epoch: number;
	region: RegionCode;
	edgeRef: string;
	endpointRef: string;
	observedAtMs: number;
	replicationLagMs: number;
	healthy: boolean;
	ttfbSamplesMs: number[];
	keyId: string;
}
export function signRegionalHealth(h: RegionalHealth, key: KeyObject) {
	return signBytes(h, 'f36-health-v1', key);
}
export function verifyRegionalHealth(
	h: RegionalHealth,
	t: RegionalTopology,
	edgeRef: string,
	now: number,
	signature: string,
	key: KeyObject,
) {
	validateRegionalTopology(t);
	if (
		!exact(
			h,
			'edgeRef,endpointRef,epoch,healthy,keyId,observedAtMs,region,replicationLagMs,topologyDigest,ttfbSamplesMs',
		) ||
		h.topologyDigest !== geoDigest(t) ||
		h.epoch !== t.epoch ||
		!t.activeRegions.includes(h.region) ||
		h.endpointRef !== t.endpoints[h.region] ||
		h.edgeRef !== edgeRef ||
		!validRef(h.keyId) ||
		!safeInt(now) ||
		!safeInt(h.observedAtMs) ||
		h.observedAtMs > now + 5000 ||
		now - h.observedAtMs > 60000 ||
		!safeInt(h.replicationLagMs, 0, 86400000) ||
		typeof h.healthy !== 'boolean' ||
		!Array.isArray(h.ttfbSamplesMs) ||
		h.ttfbSamplesMs.length < 20 ||
		h.ttfbSamplesMs.length > 200 ||
		h.ttfbSamplesMs.some((v) => typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 60000)
	)
		throw new RegionalProtocolError('Stale or invalid health evidence.');
	verifyBytes(h, 'f36-health-v1', signature, key);
	const sorted = [...h.ttfbSamplesMs].sort((a, b) => a - b);
	return {
		region: h.region,
		endpointRef: h.endpointRef,
		p95Ms: sorted[Math.ceil(sorted.length * 0.95) - 1],
		healthy: h.healthy && h.replicationLagMs <= t.maxLagMs,
		observedAtMs: h.observedAtMs,
		topologyDigest: h.topologyDigest,
	};
}
export type VerifiedHealth = ReturnType<typeof verifyRegionalHealth>;
export function chooseReadRegion(
	t: RegionalTopology,
	health: readonly VerifiedHealth[],
	now: number,
) {
	validateRegionalTopology(t);
	const active = health.filter(
		(h) =>
			h.topologyDigest === geoDigest(t) &&
			h.healthy &&
			t.activeRegions.includes(h.region) &&
			t.endpoints[h.region] === h.endpointRef &&
			h.observedAtMs <= now + 5000 &&
			now - h.observedAtMs <= 60000,
	);
	if (new Set(active.map((h) => h.region)).size !== active.length)
		throw new RegionalProtocolError('Duplicate regional observations.');
	active.sort(
		(a, b) =>
			a.p95Ms - b.p95Ms ||
			(a.region === t.homeRegion
				? -1
				: b.region === t.homeRegion
					? 1
					: a.region < b.region
						? -1
						: a.region > b.region
							? 1
							: 0),
	);
	if (!active.length)
		throw new RegionalProtocolError('No residency-compliant verified healthy region.');
	return active[0];
}
export interface RegionalFence {
	topologyDigest: string;
	epoch: number;
	holderRegion: RegionCode;
	leaseId: string;
	validFromMs: number;
	expiresAtMs: number;
	keyId: string;
}
export function signRegionalFence(f: RegionalFence, k: KeyObject) {
	return signBytes(f, 'f36-fence-v1', k);
}
export function verifyHomeFence(
	f: RegionalFence,
	t: RegionalTopology,
	now: number,
	sig: string,
	k: KeyObject,
) {
	if (
		!safeInt(now) ||
		!exact(f, 'epoch,expiresAtMs,holderRegion,keyId,leaseId,topologyDigest,validFromMs') ||
		f.topologyDigest !== geoDigest(validateRegionalTopology(t)) ||
		f.epoch !== t.epoch ||
		f.holderRegion !== t.homeRegion ||
		!validRef(f.leaseId) ||
		!validRef(f.keyId) ||
		!safeInt(f.validFromMs) ||
		!safeInt(f.expiresAtMs) ||
		f.validFromMs > now ||
		f.expiresAtMs <= now ||
		f.expiresAtMs - f.validFromMs > 60000
	)
		throw new RegionalProtocolError('Missing current home-region fencing lease.');
	verifyBytes(f, 'f36-fence-v1', sig, k);
	return {
		region: t.homeRegion,
		endpointRef: t.endpoints[t.homeRegion],
		epoch: t.epoch,
		leaseId: f.leaseId,
	};
}
export interface RegionalVersion {
	topologyDigest: string;
	epoch: number;
	keyRef: string;
	origin: RegionCode;
	sequence: number;
	clock: Partial<Record<RegionCode, number>>;
	hlcMs: number;
	hlcLogical: number;
	deleted: boolean;
	valueRef: string | null;
	valueDigest: string | null;
	keyId: string;
}
function checkVersion(v: RegionalVersion, t: RegionalTopology) {
	if (
		!exact(
			v,
			'clock,deleted,epoch,hlcLogical,hlcMs,keyId,keyRef,origin,sequence,topologyDigest,valueDigest,valueRef',
		) ||
		v.topologyDigest !== geoDigest(t) ||
		v.epoch !== t.epoch ||
		!validRef(v.keyRef) ||
		!validRef(v.keyId) ||
		!t.activeRegions.includes(v.origin) ||
		(!t.metadataMultiwriter && v.origin !== t.homeRegion) ||
		!safeInt(v.sequence, 1) ||
		!safeInt(v.hlcMs) ||
		!safeInt(v.hlcLogical, 0, 65535) ||
		!v.clock ||
		typeof v.clock !== 'object' ||
		Array.isArray(v.clock) ||
		Object.keys(v.clock).some(
			(k) => !t.activeRegions.includes(k as RegionCode) || !safeInt(v.clock[k as RegionCode]),
		) ||
		v.clock[v.origin] !== v.sequence ||
		typeof v.deleted !== 'boolean' ||
		(v.deleted
			? v.valueRef !== null || v.valueDigest !== null
			: !v.valueRef ||
				!validRef(v.valueRef) ||
				typeof v.valueDigest !== 'string' ||
				!/^[a-f0-9]{64}$/.test(v.valueDigest))
	)
		throw new RegionalProtocolError('Invalid signed region version scope.');
}
export function signRegionalVersion(v: RegionalVersion, k: KeyObject) {
	return signBytes(v, 'f36-version-v1', k);
}
export function verifyRegionalVersion(
	v: RegionalVersion,
	t: RegionalTopology,
	sig: string,
	k: KeyObject,
) {
	validateRegionalTopology(t);
	checkVersion(v, t);
	verifyBytes(v, 'f36-version-v1', sig, k);
	return v;
}
function dominates(a: RegionalVersion, b: RegionalVersion) {
	let greater = false;
	for (const r of REGION_CODES) {
		const x = a.clock[r] ?? 0,
			y = b.clock[r] ?? 0;
		if (x < y) return false;
		if (x > y) greater = true;
	}
	return greater;
}
function hlcCompare(a: RegionalVersion, b: RegionalVersion) {
	return a.hlcMs - b.hlcMs || a.hlcLogical - b.hlcLogical;
}
export function mergeRegionalFrontier(
	t: RegionalTopology,
	left: readonly RegionalVersion[],
	right: readonly RegionalVersion[],
) {
	validateRegionalTopology(t);
	if (left.length > 5 || right.length > 5)
		throw new RegionalProtocolError('Regional frontier bound exceeded.');
	const all = new Map<string, RegionalVersion>(),
		identity = new Map<string, string>();
	for (const v of [...left, ...right]) {
		checkVersion(v, t);
		const digest = geoDigest(v),
			id = v.origin + ':' + v.sequence;
		if (identity.has(id) && identity.get(id) !== digest)
			throw new RegionalProtocolError('Regional sequence equivocation.');
		identity.set(id, digest);
		all.set(digest, v);
	}
	const versions = [...all.values()];
	if (new Set(versions.map((v) => v.keyRef)).size > 1)
		throw new RegionalProtocolError('Cross-resource frontier denied.');
	for (const a of versions)
		for (const b of versions) {
			if (a === b) continue;
			const ad = dominates(a, b),
				bd = dominates(b, a);
			if (
				(a.origin === b.origin && !ad && !bd) ||
				(ad && hlcCompare(a, b) <= 0) ||
				(!ad && !bd && REGION_CODES.every((r) => (a.clock[r] ?? 0) === (b.clock[r] ?? 0)))
			)
				throw new RegionalProtocolError('Impossible causal regional version.');
		}
	const frontier = versions
		.filter((v) => !versions.some((other) => other !== v && dominates(other, v)))
		.sort((a, b) => (a.origin < b.origin ? -1 : a.origin > b.origin ? 1 : a.sequence - b.sequence));
	if (frontier.length > 5) throw new RegionalProtocolError('Regional frontier bound exceeded.');
	const ranked = [...frontier].sort((a, b) => {
		if (
			t.policy === 'home-region-wins' &&
			a.origin !== b.origin &&
			(a.origin === t.homeRegion || b.origin === t.homeRegion)
		)
			return a.origin === t.homeRegion ? -1 : 1;
		return -hlcCompare(a, b) || (a.origin < b.origin ? -1 : a.origin > b.origin ? 1 : 0);
	});
	return { frontier, winner: ranked[0] ?? null };
}
