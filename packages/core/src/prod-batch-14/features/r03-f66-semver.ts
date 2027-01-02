import { createHash } from 'node:crypto';
export const SEMVER_PATTERN =
	/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
export function parseRegistrySemver(value: string) {
	if (value.length > 128) throw new TypeError('Version too long.');
	const match = SEMVER_PATTERN.exec(value);
	if (!match) throw new TypeError('Invalid semantic version.');
	const pre = match[4]?.split('.') ?? [];
	if (pre.some((s) => /^\d+$/.test(s) && s.length > 1 && s.startsWith('0')))
		throw new TypeError('Invalid numeric prerelease identifier.');
	return {
		core: [BigInt(match[1]), BigInt(match[2]), BigInt(match[3])],
		pre,
		build: match[5] ?? null,
	};
}
function order(a: bigint, b: bigint) {
	return a < b ? -1 : a > b ? 1 : 0;
}
function compareId(a: string, b: string) {
	const an = /^\d+$/.test(a),
		bn = /^\d+$/.test(b);
	if (an && bn) return order(BigInt(a), BigInt(b));
	if (an !== bn) return an ? -1 : 1;
	return a < b ? -1 : a > b ? 1 : 0;
}
export function compareRegistrySemver(a: string, b: string) {
	const x = parseRegistrySemver(a),
		y = parseRegistrySemver(b);
	for (let i = 0; i < 3; i++) {
		const c = order(x.core[i], y.core[i]);
		if (c) return c;
	}
	if (!x.pre.length || !y.pre.length)
		return x.pre.length === y.pre.length ? 0 : x.pre.length ? -1 : 1;
	for (let i = 0; i < Math.min(x.pre.length, y.pre.length); i++) {
		const c = compareId(x.pre[i], y.pre[i]);
		if (c) return c;
	}
	return order(BigInt(x.pre.length), BigInt(y.pre.length));
}
const hex = (v: unknown): v is string => typeof v === 'string' && /^sha256:[a-f0-9]{64}$/.test(v);
const digest = (bytes: Buffer) => 'sha256:' + createHash('sha256').update(bytes).digest('hex');
export type VerifiedPackageArtifact = {
	manifestBytes: Buffer;
	workflowBytes: Buffer;
	manifestDigest: string;
	workflowDigest: string;
	revisionDigest: string;
	receiptId: string;
	ownerTenantId: string;
	packageName: string;
	semver: string;
	visibility: 'private_org' | 'public_marketplace';
};
/** Verify fetched OCI manifest and actual workflow layer bytes. A tag alone
 * never proves an immutable release; the canonical F05 revision verifier is
 * an additional authority check performed by the registry. */
function verifyArtifactDigests(a: VerifiedPackageArtifact) {
	if (
		!Buffer.isBuffer(a.manifestBytes) ||
		!Buffer.isBuffer(a.workflowBytes) ||
		a.manifestBytes.length > 1048576 ||
		a.workflowBytes.length > 1048576 ||
		!hex(a.manifestDigest) ||
		!hex(a.workflowDigest) ||
		!/^([a-f0-9]{64})$/.test(a.revisionDigest)
	)
		throw new TypeError('Invalid artifact bounds or digest.');
	if (digest(a.manifestBytes) !== a.manifestDigest || digest(a.workflowBytes) !== a.workflowDigest)
		throw new TypeError('Artifact digest mismatch.');
}

function verifyManifest(a: VerifiedPackageArtifact) {
	const manifest: unknown = JSON.parse(a.manifestBytes.toString('utf8'));
	if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest))
		throw new TypeError('Invalid OCI manifest.');
	const obj = manifest as Record<string, unknown>;
	if (
		obj.schemaVersion !== 2 ||
		obj.mediaType !== 'application/vnd.oci.image.manifest.v1+json' ||
		!Array.isArray(obj.layers) ||
		obj.layers.length !== 1
	)
		throw new TypeError('Unsupported OCI workflow manifest.');
	const layer: unknown = obj.layers[0];
	if (!layer || typeof layer !== 'object' || Array.isArray(layer))
		throw new TypeError('Invalid workflow layer.');
	const l = layer as Record<string, unknown>;
	if (
		l.digest !== a.workflowDigest ||
		l.size !== a.workflowBytes.length ||
		l.mediaType !== 'application/vnd.nrj8n.workflow+json'
	)
		throw new TypeError('OCI workflow layer mismatch.');
	const config = obj.config;
	if (
		!config ||
		typeof config !== 'object' ||
		Array.isArray(config) ||
		!hex((config as Record<string, unknown>).digest)
	)
		throw new TypeError('OCI configuration descriptor missing.');
}

export function verifyRegistryArtifact(a: VerifiedPackageArtifact) {
	verifyArtifactDigests(a);
	verifyManifest(a);
	const workflow: unknown = JSON.parse(a.workflowBytes.toString('utf8'));
	if (
		!workflow ||
		typeof workflow !== 'object' ||
		Array.isArray(workflow) ||
		!Array.isArray((workflow as Record<string, unknown>).nodes)
	)
		throw new TypeError('Invalid workflow layer.');
	return {
		manifestDigest: a.manifestDigest,
		workflowDigest: a.workflowDigest,
		revisionDigest: a.revisionDigest,
	};
}
