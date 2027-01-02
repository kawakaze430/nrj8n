import { createHash, sign, verify, type KeyObject } from 'node:crypto';

const digestPattern = /^[a-f0-9]{64}$/;
const refPattern = /^[A-Za-z0-9_.:/-]{1,160}$/;
const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,51}[a-z0-9])?$/;
const registryPattern = /^[a-z0-9](?:[a-z0-9.-]{0,250}[a-z0-9])?(?::[0-9]{1,5})?$/;
const filePattern = /^[A-Za-z0-9_./-]{1,240}$/;
const MAX_TOTAL = 128 * 1024 ** 3,
	MAX_FILE = 32 * 1024 ** 3,
	MAX_JSON = 2 * 1024 * 1024;
export type ImageRole = 'n8n' | 'postgres';
export interface SovereignImage {
	role: ImageRole;
	reference: string;
	digest: string;
	platform: 'linux/amd64' | 'linux/arm64';
}
export interface SovereignFile {
	path: string;
	bytes: number;
	sha256: string;
}
export interface SovereignManifest {
	version: 1;
	tenantId: string;
	workspaceId: string;
	releaseName: string;
	namespace: string;
	chartVersion: string;
	gitRevision: string;
	registry: string;
	images: SovereignImage[];
	files: SovereignFile[];
}
export interface SovereignReader {
	list(): Promise<string[]>;
	open(path: string, signal?: AbortSignal): AsyncIterable<Buffer>;
}
function exact(v: unknown, keys: string): v is Record<string, unknown> {
	return (
		!!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === keys
	);
}
function canonical(v: unknown): string {
	if (v === null || typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v);
	if (typeof v === 'number' && Number.isFinite(v)) return JSON.stringify(v);
	if (Array.isArray(v)) {
		const items: string[] = [];
		for (let i = 0; i < v.length; i++) {
			if (!Object.hasOwn(v, i)) throw Error('Sparse JSON array.');
			items.push(canonical(v[i]));
		}
		return '[' + items.join(',') + ']';
	}
	if (
		v &&
		typeof v === 'object' &&
		(Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null)
	) {
		const r = v as Record<string, unknown>;
		return (
			'{' +
			Object.keys(r)
				.sort()
				.map((k) => JSON.stringify(k) + ':' + canonical(r[k]))
				.join(',') +
			'}'
		);
	}
	throw Error('Invalid canonical JSON.');
}
export const sovereignDigest = (v: unknown) =>
	createHash('sha256').update(canonical(v), 'utf8').digest('hex');
export const sovereignByteDigest = (v: Buffer) => createHash('sha256').update(v).digest('hex');
export function safeBundlePath(path: string) {
	return (
		typeof path === 'string' &&
		filePattern.test(path) &&
		path.split('/').every((s) => s !== '' && s !== '.' && s !== '..') &&
		!['manifest.json', 'signature.hex'].includes(path)
	);
}
export function validatePinnedOciDigests(digests: readonly string[], registry?: string) {
	if (
		!Array.isArray(digests) ||
		digests.length < 1 ||
		digests.length > 64 ||
		new Set(digests).size !== digests.length
	)
		throw Error('Invalid pinned image list.');
	for (const ref of digests) {
		if (
			typeof ref !== 'string' ||
			ref.length > 512 ||
			!/^[a-z0-9.-]+(?::[0-9]{1,5})?\/[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}$/.test(ref) ||
			ref
				.split('@')[0]
				.split('/')
				.some((v) => v === '.' || v === '..' || v === '') ||
			(registry !== undefined && !ref.startsWith(registry + '/'))
		)
			throw Error('Image must be pinned to the approved local registry.');
	}
}
const required = [
	'oci/oci-layout',
	'oci/index.json',
	'deploy/compose.yaml',
	'deploy/helm/Chart.yaml',
	'deploy/helm/values.yaml',
	'rendered/compose.json',
	'rendered/kubernetes.json',
	'sbom/spdx.json',
	'LICENSES.txt',
];
function validateReleaseIdentity(m: SovereignManifest) {
	if (
		m.version !== 1 ||
		![m.releaseName, m.namespace, m.chartVersion, m.gitRevision, m.registry].every(
			(v) => typeof v === 'string',
		) ||
		typeof m.tenantId !== 'string' ||
		!refPattern.test(m.tenantId) ||
		typeof m.workspaceId !== 'string' ||
		!refPattern.test(m.workspaceId) ||
		!dnsLabel.test(m.releaseName) ||
		!dnsLabel.test(m.namespace) ||
		!/^\d+\.\d+\.\d+$/.test(m.chartVersion) ||
		!/^[a-f0-9]{40}$/.test(m.gitRevision) ||
		!registryPattern.test(m.registry) ||
		m.registry.includes('..')
	)
		throw Error('Invalid sovereign release identity.');
}
function validateImageInventory(m: SovereignManifest) {
	if (
		!Array.isArray(m.images) ||
		m.images.length !== 2 ||
		m.images.map((i) => i.role).join(',') !== 'n8n,postgres'
	)
		throw Error('Exactly ordered n8n and PostgreSQL image roles are required.');
	for (const i of m.images) {
		if (
			!exact(i, 'digest,platform,reference,role') ||
			!/^sha256:[a-f0-9]{64}$/.test(i.digest) ||
			!i.reference.endsWith('@' + i.digest) ||
			!['linux/amd64', 'linux/arm64'].includes(i.platform)
		)
			throw Error('Invalid image descriptor.');
	}
	validatePinnedOciDigests(
		m.images.map((i) => i.reference),
		m.registry,
	);
}
function validateFileInventory(m: SovereignManifest) {
	if (
		new Set(m.images.map((i) => i.digest)).size !== m.images.length ||
		!Array.isArray(m.files) ||
		m.files.length < required.length ||
		m.files.length > 4096
	)
		throw Error('Invalid bundle file inventory.');
	let total = 0,
		last = '';
	const seen = new Set<string>();
	const allowed = (p: string) =>
		required.includes(p) ||
		/^oci\/blobs\/sha256\/[a-f0-9]{64}$/.test(p) ||
		/^deploy\/helm\/templates\/[A-Za-z0-9_-]+\.(?:yaml|tpl)$/.test(p) ||
		p === 'deploy/helm/values.schema.json';
	for (const f of m.files) {
		if (
			!exact(f, 'bytes,path,sha256') ||
			!safeBundlePath(f.path) ||
			!allowed(f.path) ||
			!Number.isSafeInteger(f.bytes) ||
			f.bytes < 0 ||
			f.bytes > MAX_FILE ||
			!digestPattern.test(f.sha256) ||
			f.path <= last ||
			seen.has(f.path)
		)
			throw Error('Invalid or unordered artifact manifest.');
		if (f.path.startsWith('oci/blobs/') && f.path !== 'oci/blobs/sha256/' + f.sha256)
			throw Error('OCI blob path must equal content digest.');
		if ((total += f.bytes) > MAX_TOTAL) throw Error('Offline bundle size exceeded.');
		last = f.path;
		seen.add(f.path);
	}
	if (
		!required.every((p) => seen.has(p)) ||
		!m.files.some((f) => f.path.startsWith('deploy/helm/templates/'))
	)
		throw Error('Incomplete offline package.');
}
export function validateSovereignManifest(raw: unknown): SovereignManifest {
	if (
		!exact(
			raw,
			'chartVersion,files,gitRevision,images,namespace,registry,releaseName,tenantId,version,workspaceId',
		)
	)
		throw Error('Invalid exact sovereign manifest schema.');
	const m = raw as unknown as SovereignManifest;
	validateReleaseIdentity(m);
	validateImageInventory(m);
	validateFileInventory(m);
	return m;
}
export function signSovereignManifest(raw: unknown, key: KeyObject) {
	const m = validateSovereignManifest(raw);
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid trusted bundle signing key.');
	return sign(null, Buffer.from(canonical(['nrj8n-sovereign-v1', m])), key).toString('hex');
}
export function verifySovereignManifest(raw: unknown, signature: string, key: KeyObject) {
	const m = validateSovereignManifest(raw);
	if (
		typeof signature !== 'string' ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(
			null,
			Buffer.from(canonical(['nrj8n-sovereign-v1', m])),
			key,
			Buffer.from(signature, 'hex'),
		)
	)
		throw Error('Offline manifest signature invalid.');
	return m;
}
export async function hashSovereignFile(
	reader: SovereignReader,
	path: string,
	limit: number,
	signal?: AbortSignal,
	collect = false,
) {
	if (!safeBundlePath(path) || !Number.isSafeInteger(limit) || limit < 0 || limit > MAX_FILE)
		throw Error('Artifact path or size invalid.');
	const hash = createHash('sha256'),
		chunks: Buffer[] = [];
	let bytes = 0;
	for await (const data of reader.open(path, signal)) {
		if (
			signal?.aborted ||
			!Buffer.isBuffer(data) ||
			(bytes += data.length) > limit ||
			(collect && bytes > MAX_JSON)
		)
			throw Error('Artifact cancelled or declared byte limit exceeded.');
		hash.update(data);
		if (collect) chunks.push(data);
	}
	if (signal?.aborted) throw Error('Artifact verification cancelled.');
	return { bytes, sha256: hash.digest('hex'), buffer: collect ? Buffer.concat(chunks) : null };
}
type Descriptor = {
	mediaType: string;
	digest: string;
	size: number;
	urls?: unknown;
	data?: unknown;
};
function descriptor(raw: unknown, media: readonly string[]): Descriptor {
	if (!raw || typeof raw !== 'object') throw Error('OCI descriptor missing.');
	const d = raw as Descriptor;
	if (
		!media.includes(d.mediaType) ||
		!/^sha256:[a-f0-9]{64}$/.test(d.digest) ||
		!Number.isSafeInteger(d.size) ||
		d.size < 0 ||
		d.size > MAX_FILE ||
		d.urls !== undefined ||
		d.data !== undefined
	)
		throw Error('Untrusted or external OCI descriptor.');
	return d;
}
const OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json',
	OCI_CONFIG = 'application/vnd.oci.image.config.v1+json',
	LAYERS = [
		'application/vnd.oci.image.layer.v1.tar',
		'application/vnd.oci.image.layer.v1.tar+gzip',
		'application/vnd.oci.image.layer.v1.tar+zstd',
	];
function asMap(v: unknown): Record<string, unknown> {
	if (!v || typeof v !== 'object' || Array.isArray(v)) throw Error('Expected object evidence.');
	return v as Record<string, unknown>;
}
function list(v: unknown): unknown[] {
	if (!Array.isArray(v)) throw Error('Expected array evidence.');
	return v;
}
function imageRef(m: SovereignManifest, role: ImageRole) {
	return m.images.find((i) => i.role === role)?.reference;
}
function validateComposeRuntime(
	s: Record<string, unknown>,
	m: SovereignManifest,
	role: ImageRole,
	networkName: string,
) {
	if (
		s.image !== imageRef(m, role) ||
		s.pull_policy !== 'never' ||
		s.build !== undefined ||
		s.network_mode !== undefined ||
		s.privileged === true ||
		s.pid !== undefined ||
		s.ipc !== undefined ||
		s.devices !== undefined ||
		s.cap_add !== undefined
	)
		throw Error('Unsafe Compose image or host access.');
	const joined = Array.isArray(s.networks) ? s.networks : Object.keys(asMap(s.networks));
	if (
		joined.length !== 1 ||
		joined[0] !== networkName ||
		typeof s.user !== 'string' ||
		!/^([1-9][0-9]*):([1-9][0-9]*)$/.test(s.user) ||
		!list(s.cap_drop ?? []).includes('ALL') ||
		!list(s.security_opt ?? []).some(
			(x) => x === 'no-new-privileges:true' || x === 'no-new-privileges=true',
		)
	)
		throw Error('Compose isolation or rootless hardening missing.');
}
function validateComposeMountsAndPorts(s: Record<string, unknown>, role: ImageRole) {
	for (const v of list(s.volumes ?? [])) {
		const mount = asMap(v);
		if (
			mount.type !== 'volume' ||
			typeof mount.target !== 'string' ||
			!mount.target.startsWith('/') ||
			mount.target.includes('docker.sock')
		)
			throw Error('Only named local volumes are permitted.');
	}
	for (const v of list(s.ports ?? [])) {
		const port = asMap(v);
		if (role !== 'n8n' || port.host_ip !== '127.0.0.1' || port.target !== 5678)
			throw Error('Compose exposure must be loopback n8n only.');
	}
}
export function validateRenderedCompose(raw: unknown, m: SovereignManifest) {
	const doc = asMap(raw),
		services = asMap(doc.services),
		networks = asMap(doc.networks),
		networkName = Object.keys(networks)[0];
	if (
		Object.keys(services).sort().join(',') !== 'n8n,postgres' ||
		Object.keys(networks).length !== 1 ||
		!Object.is(asMap(Object.values(networks)[0]).internal, true) ||
		asMap(Object.values(networks)[0]).external === true
	)
		throw Error('Compose must use exactly two services and isolated internal network.');
	for (const role of ['n8n', 'postgres'] as const) {
		const s = asMap(services[role]);
		validateComposeRuntime(s, m, role, networkName);
		validateComposeMountsAndPorts(s, role);
	}
}
function safeNetworkPeer(raw: unknown) {
	const p = asMap(raw);
	if (p.ipBlock !== undefined || (p.namespaceSelector === undefined && p.podSelector === undefined))
		throw Error('Unbounded network policy peer.');
	if (p.namespaceSelector !== undefined) {
		const n = asMap(asMap(p.namespaceSelector).matchLabels),
			dns = asMap(asMap(p.podSelector).matchLabels);
		if (
			Object.keys(n).join(',') !== 'kubernetes.io/metadata.name' ||
			n['kubernetes.io/metadata.name'] !== 'kube-system' ||
			Object.keys(dns).join(',') !== 'k8s-app' ||
			dns['k8s-app'] !== 'kube-dns'
		)
			throw Error('Only explicit cluster DNS peer allowed.');
	}
	if (p.podSelector !== undefined) {
		const psel = asMap(asMap(p.podSelector).matchLabels);
		if (Object.keys(psel).length < 1) throw Error('Unbounded pod selector.');
	}
}
function validateKubernetesContainer(c0: unknown, m: SovereignManifest, roles: Set<string>) {
	const c = asMap(c0),
		security = asMap(c.securityContext),
		role = c.name as ImageRole;
	if (
		!['n8n', 'postgres'].includes(role) ||
		roles.has(role) ||
		c.image !== imageRef(m, role) ||
		!['Never', 'IfNotPresent'].includes(String(c.imagePullPolicy)) ||
		security.privileged === true ||
		security.allowPrivilegeEscalation !== false ||
		security.runAsNonRoot !== true ||
		!Number.isSafeInteger(security.runAsUser) ||
		Number(security.runAsUser) <= 0 ||
		c.command !== undefined ||
		c.args !== undefined
	)
		throw Error('Unpinned or privileged container.');
	const drop = list(asMap(security.capabilities).drop);
	if (!drop.includes('ALL') || asMap(security.seccompProfile).type !== 'RuntimeDefault')
		throw Error('Container hardening missing.');
	roles.add(role);
}
function validateKubernetesWorkload(
	spec: Record<string, unknown>,
	m: SovereignManifest,
	roles: Set<string>,
) {
	const template = asMap(spec.template),
		pod = asMap(template.spec),
		labels = asMap(asMap(template.metadata).labels);
	if (labels['app.kubernetes.io/instance'] !== m.releaseName)
		throw Error('Workload must be selected by release isolation.');
	if (
		pod.hostNetwork === true ||
		pod.hostPID === true ||
		pod.hostIPC === true ||
		pod.automountServiceAccountToken !== false ||
		list(pod.initContainers ?? []).length ||
		list(pod.ephemeralContainers ?? []).length
	)
		throw Error('Unsafe workload host privileges.');
	for (const v of list(pod.volumes ?? []))
		if (asMap(v).hostPath !== undefined) throw Error('Host path denied.');
	const containers = list(pod.containers);
	if (containers.length !== 1) throw Error('Unexpected sidecar.');
	for (const c0 of containers) validateKubernetesContainer(c0, m, roles);
}
function validateKubernetesNetwork(spec: Record<string, unknown>, m: SovereignManifest) {
	let deny = false;
	const types = list(spec.policyTypes);
	if (
		types.includes('Ingress') &&
		types.includes('Egress') &&
		list(spec.ingress ?? []).length === 0 &&
		list(spec.egress ?? []).length === 0
	) {
		const labels = asMap(asMap(spec.podSelector).matchLabels);
		if (Object.keys(labels).length === 1 && labels['app.kubernetes.io/instance'] === m.releaseName)
			deny = true;
	}
	for (const [rules, peer] of [
		[spec.ingress ?? [], 'from'],
		[spec.egress ?? [], 'to'],
	] as const)
		for (const r0 of list(rules)) {
			const r = asMap(r0),
				peers = list(r[peer]),
				ports = list(r.ports);
			if (!peers.length || !ports.length) throw Error('Unbounded network policy rule.');
			for (const p of peers) {
				safeNetworkPeer(p);
				if (
					asMap(p).namespaceSelector !== undefined &&
					(peer !== 'to' || ports.some((x) => asMap(x).port !== 53))
				)
					throw Error('DNS egress must be only port 53.');
			}
		}
	return deny;
}
export function validateRenderedKubernetes(raw: unknown, m: SovereignManifest) {
	const docs = list(raw);
	if (docs.length < 5 || docs.length > 30) throw Error('Incomplete rendered Kubernetes bundle.');
	const roles = new Set<string>();
	let deny = false;
	for (const item of docs) {
		const d = asMap(item),
			metadata = asMap(d.metadata),
			spec = asMap(d.spec ?? {});
		if (metadata.namespace !== undefined && metadata.namespace !== m.namespace)
			throw Error('Unexpected deployment namespace.');
		switch (d.kind) {
			case 'Deployment':
			case 'StatefulSet': {
				validateKubernetesWorkload(spec, m, roles);
				break;
			}
			case 'Service':
				if (
					spec.type !== 'ClusterIP' ||
					spec.externalIPs !== undefined ||
					spec.externalName !== undefined ||
					list(spec.ports ?? []).some((x) => asMap(x).nodePort !== undefined)
				)
					throw Error('External Service exposure denied.');
				break;
			case 'NetworkPolicy': {
				if (validateKubernetesNetwork(spec, m)) deny = true;
				break;
			}
			case 'PersistentVolumeClaim':
			case 'ConfigMap':
			case 'ServiceAccount':
				break;
			default:
				throw Error('Unexpected Kubernetes resource kind.');
		}
	}
	if (!roles.has('n8n') || !roles.has('postgres') || !deny)
		throw Error('Missing workloads or default deny policy.');
}
function validateSovereignSbom(raw: unknown, m: SovereignManifest) {
	const sbom = asMap(raw);
	if (
		typeof sbom.spdxVersion !== 'string' ||
		!sbom.spdxVersion.startsWith('SPDX-2.') ||
		!list(sbom.packages).length
	)
		throw Error('Missing SPDX package inventory.');
	for (const image of m.images) {
		if (
			!list(sbom.packages).some((p) =>
				list(asMap(p).checksums ?? []).some(
					(c) =>
						asMap(c).algorithm === 'SHA256' && asMap(c).checksumValue === image.digest.slice(7),
				),
			)
		)
			throw Error('SPDX inventory missing pinned image digest.');
	}
}
export async function verifySovereignBundle(
	raw: unknown,
	signature: string,
	key: KeyObject,
	reader: SovereignReader,
	signal?: AbortSignal,
) {
	const m = verifySovereignManifest(raw, signature, key),
		fileMap = new Map(m.files.map((f) => [f.path, f]));
	const paths = await reader.list();
	if (
		paths.length !== fileMap.size ||
		new Set(paths).size !== paths.length ||
		paths.some((p) => !fileMap.has(p))
	)
		throw Error('Offline package inventory mismatch.');
	let total = 0;
	for (const f of m.files) {
		const got = await hashSovereignFile(reader, f.path, f.bytes, signal);
		if (got.bytes !== f.bytes || got.sha256 !== f.sha256)
			throw Error('Artifact digest or byte count mismatch.');
		total += got.bytes;
	}
	const readJson = async (path: string) => {
		const f = fileMap.get(path);
		if (!f || f.bytes > MAX_JSON) throw Error('Missing or oversized JSON artifact.');
		const got = await hashSovereignFile(reader, path, f.bytes, signal, true);
		if (got.bytes !== f.bytes || got.sha256 !== f.sha256 || !got.buffer)
			throw Error('JSON evidence changed.');
		return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(got.buffer)) as unknown;
	};
	const layout = asMap(await readJson('oci/oci-layout'));
	if (layout.imageLayoutVersion !== '1.0.0') throw Error('Unsupported OCI layout.');
	const index = asMap(await readJson('oci/index.json')),
		roots = list(index.manifests).map((d) => descriptor(d, [OCI_MANIFEST]));
	if (
		index.schemaVersion !== 2 ||
		roots.length !== m.images.length ||
		new Set(roots.map((x) => x.digest)).size !== roots.length
	)
		throw Error('OCI index does not match pinned image roles.');
	const visited = new Set<string>();
	const checkBlob = (d: Descriptor) => {
		const p = 'oci/blobs/sha256/' + d.digest.slice(7),
			f = fileMap.get(p);
		if (!f || f.bytes !== d.size || f.sha256 !== d.digest.slice(7))
			throw Error('Missing referenced OCI content.');
		visited.add(p);
		return p;
	};
	for (const image of m.images) {
		const root = roots.find((d) => d.digest === image.digest);
		if (!root) throw Error('Pinned image missing from OCI index.');
		const manifest = asMap(await readJson(checkBlob(root)));
		if (manifest.schemaVersion !== 2) throw Error('Unsupported OCI manifest.');
		const config = asMap(await readJson(checkBlob(descriptor(manifest.config, [OCI_CONFIG]))));
		if (
			typeof config.os !== 'string' ||
			typeof config.architecture !== 'string' ||
			config.os + '/' + config.architecture !== image.platform
		)
			throw Error('OCI platform mismatch.');
		const layers = list(manifest.layers);
		if (!layers.length || layers.length > 256) throw Error('Invalid OCI layer inventory.');
		for (const x of layers) checkBlob(descriptor(x, LAYERS));
		const diff = list(asMap(config.rootfs).diff_ids);
		if (
			diff.length !== layers.length ||
			!diff.every((x) => typeof x === 'string' && /^sha256:[a-f0-9]{64}$/.test(x))
		)
			throw Error('OCI rootfs layer mismatch.');
	}
	if (m.files.some((f) => f.path.startsWith('oci/blobs/') && !visited.has(f.path)))
		throw Error('Unreferenced OCI blob.');
	validateRenderedCompose(await readJson('rendered/compose.json'), m);
	validateRenderedKubernetes(await readJson('rendered/kubernetes.json'), m);
	validateSovereignSbom(await readJson('sbom/spdx.json'), m);
	return {
		manifestDigest: sovereignDigest(m),
		files: m.files.length,
		bytes: total,
		imageCount: m.images.length,
	};
}

export interface ReconcileBinding {
	tenantId: string;
	workspaceId: string;
	releaseId: string;
	targetRef: string;
	clusterRef: string;
	manifestDigest: string;
	gitRevision: string;
	expectedRevision: string | null;
	operationId: string;
}
export interface ReconcileReceipt extends ReconcileBinding {
	keyId: string;
	observedImageDigests: string[];
	localRegistryOnly: true;
	networkPolicyEnforced: true;
	ready: true;
	bootSeconds: number;
}
function receiptBytes(r: ReconcileReceipt) {
	if (
		!exact(
			r,
			'bootSeconds,clusterRef,expectedRevision,gitRevision,keyId,localRegistryOnly,manifestDigest,networkPolicyEnforced,observedImageDigests,operationId,ready,releaseId,targetRef,tenantId,workspaceId',
		) ||
		!digestPattern.test(r.operationId) ||
		!digestPattern.test(r.manifestDigest) ||
		!/^[a-f0-9]{40}$/.test(r.gitRevision) ||
		(r.expectedRevision !== null && !/^[a-f0-9]{40}$/.test(r.expectedRevision)) ||
		!refPattern.test(r.keyId) ||
		!Object.is(r.localRegistryOnly, true) ||
		!Object.is(r.networkPolicyEnforced, true) ||
		!Object.is(r.ready, true) ||
		!Number.isFinite(r.bootSeconds) ||
		r.bootSeconds < 0 ||
		r.bootSeconds > 7200 ||
		!Array.isArray(r.observedImageDigests) ||
		r.observedImageDigests.length !== 2 ||
		!r.observedImageDigests.every((d) => /^sha256:[a-f0-9]{64}$/.test(d))
	)
		throw Error('Invalid sovereign reconciliation receipt.');
	return Buffer.from(canonical(['nrj8n-sovereign-reconcile-v1', r]));
}
export function signSovereignReconcile(r: ReconcileReceipt, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid reconciler key.');
	return sign(null, receiptBytes(r), key).toString('hex');
}
export function verifySovereignReconcile(
	r: ReconcileReceipt,
	b: ReconcileBinding,
	images: readonly string[],
	signature: string,
	key: KeyObject,
) {
	if (
		Object.keys(b).some((k) => r[k as keyof ReconcileBinding] !== b[k as keyof ReconcileBinding]) ||
		r.observedImageDigests.join(',') !== [...images].sort().join(',') ||
		!/^[a-f0-9]{128}$/.test(signature) ||
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!verify(null, receiptBytes(r), key, Buffer.from(signature, 'hex'))
	)
		throw Error('Reconciliation scope, image evidence or signature invalid.');
}
