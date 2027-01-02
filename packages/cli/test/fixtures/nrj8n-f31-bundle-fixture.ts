import {
	sovereignByteDigest,
	type SovereignManifest,
	type SovereignReader,
	type SovereignImage,
} from 'n8n-core';
export function makeSovereignFixture(tenantId: string, workspaceId: string) {
	const files = new Map<string, Buffer>(),
		put = (name: string, v: unknown) => files.set(name, Buffer.from(JSON.stringify(v), 'utf8'));
	const blob = (mediaType: string, bytes: Buffer) => {
		const sha = sovereignByteDigest(bytes);
		files.set('oci/blobs/sha256/' + sha, bytes);
		return { mediaType, digest: 'sha256:' + sha, size: bytes.length };
	};
	const layer = blob('application/vnd.oci.image.layer.v1.tar', Buffer.alloc(1024)),
		images: SovereignImage[] = [],
		roots: unknown[] = [];
	for (const role of ['n8n', 'postgres'] as const) {
		const config = blob(
			'application/vnd.oci.image.config.v1+json',
			Buffer.from(
				JSON.stringify({
					architecture: 'amd64',
					os: 'linux',
					rootfs: { type: 'layers', diff_ids: [layer.digest] },
					config: { Labels: { fixture: role } },
				}),
			),
		);
		const manifest = blob(
			'application/vnd.oci.image.manifest.v1+json',
			Buffer.from(
				JSON.stringify({
					schemaVersion: 2,
					mediaType: 'application/vnd.oci.image.manifest.v1+json',
					config,
					layers: [layer],
				}),
			),
		);
		roots.push(manifest);
		images.push({
			role,
			reference: 'registry.internal:5000/' + role + '@' + manifest.digest,
			digest: manifest.digest,
			platform: 'linux/amd64',
		});
	}
	put('oci/oci-layout', { imageLayoutVersion: '1.0.0' });
	put('oci/index.json', { schemaVersion: 2, manifests: roots });
	files.set('deploy/compose.yaml', Buffer.from('fixture compose source'));
	files.set('deploy/helm/Chart.yaml', Buffer.from('fixture chart'));
	files.set('deploy/helm/values.yaml', Buffer.from('fixture values'));
	files.set('deploy/helm/templates/workloads.yaml', Buffer.from('fixture template'));
	files.set('LICENSES.txt', Buffer.from('synthetic test fixture, not a distributable image'));
	const common = {
		pull_policy: 'never',
		cap_drop: ['ALL'],
		security_opt: ['no-new-privileges:true'],
		networks: { isolated: null },
		volumes: [{ type: 'volume', target: '/data' }],
	};
	put('rendered/compose.json', {
		services: {
			n8n: {
				...common,
				image: images[0].reference,
				user: '1000:1000',
				ports: [{ host_ip: '127.0.0.1', target: 5678 }],
			},
			postgres: { ...common, image: images[1].reference, user: '999:999' },
		},
		networks: { isolated: { internal: true } },
	});
	const labels = { 'app.kubernetes.io/instance': 'nrj8n' },
		security = {
			runAsNonRoot: true,
			runAsUser: 1000,
			allowPrivilegeEscalation: false,
			capabilities: { drop: ['ALL'] },
			seccompProfile: { type: 'RuntimeDefault' },
		};
	put('rendered/kubernetes.json', [
		...images.map((i) => ({
			kind: i.role === 'n8n' ? 'Deployment' : 'StatefulSet',
			metadata: { namespace: 'sovereign-test' },
			spec: {
				template: {
					metadata: { labels },
					spec: {
						automountServiceAccountToken: false,
						containers: [
							{
								name: i.role,
								image: i.reference,
								imagePullPolicy: 'IfNotPresent',
								securityContext: security,
							},
						],
					},
				},
			},
		})),
		{
			kind: 'Service',
			metadata: { namespace: 'sovereign-test' },
			spec: { type: 'ClusterIP', ports: [{ port: 5678 }] },
		},
		{
			kind: 'Service',
			metadata: { namespace: 'sovereign-test' },
			spec: { type: 'ClusterIP', ports: [{ port: 5432 }] },
		},
		{
			kind: 'NetworkPolicy',
			metadata: { namespace: 'sovereign-test' },
			spec: {
				podSelector: { matchLabels: labels },
				policyTypes: ['Ingress', 'Egress'],
				ingress: [],
				egress: [],
			},
		},
	]);
	put('sbom/spdx.json', {
		spdxVersion: 'SPDX-2.3',
		packages: images.map((i) => ({
			name: i.role,
			checksums: [{ algorithm: 'SHA256', checksumValue: i.digest.slice(7) }],
		})),
	});
	const refresh = (): SovereignManifest => ({
		version: 1,
		tenantId,
		workspaceId,
		releaseName: 'nrj8n',
		namespace: 'sovereign-test',
		chartVersion: '0.1.0',
		gitRevision: 'a'.repeat(40),
		registry: 'registry.internal:5000',
		images,
		files: [...files.keys()].sort().map((path) => ({
			path,
			bytes: files.get(path)!.length,
			sha256: sovereignByteDigest(files.get(path)!),
		})),
	});
	const reader: SovereignReader = {
		list: async () => await Promise.resolve([...files.keys()]),
		async *open(path, signal) {
			const data = files.get(path);
			if (!data || signal?.aborted) throw Error('missing fixture file');
			for (let at = 0; at < data.length; at += 64) {
				if (signal?.aborted) throw Error('cancelled');
				yield Buffer.from(data.subarray(at, at + 64));
			}
		},
	};
	return { files, reader, refresh, images };
}
