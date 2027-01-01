import { createHash } from 'node:crypto';

export interface AirgapDeploymentConfig {
	clusterName: string;
	namespace: string;
	registryHost: string;
	secretsProvider: 'hashicorp_vault' | 'aws_kms' | 'r08_e2ee_kms';
	minReplicas: number;
	maxReplicas: number;
	targetJobsPerWorker: number;
}
export interface NetworkPeer {
	namespace: string;
	labelKey: string;
	labelValue: string;
}
export interface AirgapApprovedProfile {
	tenantId: string;
	clusterUid: string;
	clusterName: string;
	namespace: string;
	registryHost: string;
	imageRepository: string;
	imageDigest: string;
	fipsModuleEvidenceDigest: string;
	tlsPolicyEvidenceDigest: string;
	dedicatedNamespaceAttestationDigest: string;
	multiMainLicensed: true;
	imagePullSecret: string;
	tlsSecret: string;
	caSecret: string;
	secretStoreName: string;
	secretStoreKind: 'SecretStore' | 'ClusterSecretStore';
	secretApiVersion: 'external-secrets.io/v1' | 'external-secrets.io/v1beta1';
	secretsProvider: AirgapDeploymentConfig['secretsProvider'];
	remoteSecretKey: string;
	dns: NetworkPeer;
	postgres: NetworkPeer;
	redis: NetworkPeer;
	ingress: NetworkPeer;
	queueMetricName: string;
}
type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Manifest = {
	apiVersion: string;
	kind: string;
	metadata: { name: string; namespace?: string; [key: string]: Json | undefined };
	[key: string]: unknown;
};
const digest = (s: string) => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const label = (s: string) =>
	typeof s === 'string' && /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(s);
function safeHost(s: string) {
	if (typeof s !== 'string' || s.length > 253 || !/^[a-z0-9.-]+(?::[0-9]{1,5})?$/.test(s))
		return false;
	const [host, port] = s.split(':');
	return (
		host.includes('.') &&
		host.split('.').every(label) &&
		(port === undefined || (Number(port) >= 1 && Number(port) <= 65535))
	);
}
function checkPeer(peer: NetworkPeer) {
	if (
		!peer ||
		!label(peer.namespace) ||
		!/^([a-z0-9.-]+\/)?[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/.test(peer.labelKey) ||
		!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/.test(peer.labelValue)
	)
		throw new Error('Invalid approved network peer.');
}
function peerSelector(peer: NetworkPeer) {
	checkPeer(peer);
	return {
		namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': peer.namespace } },
		podSelector: { matchLabels: { [peer.labelKey]: peer.labelValue } },
	};
}
function canonical(value: unknown): string {
	if (
		value === null ||
		typeof value === 'string' ||
		typeof value === 'boolean' ||
		(typeof value === 'number' && Number.isFinite(value))
	)
		return JSON.stringify(value);
	if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
	if (value && typeof value === 'object') {
		const obj = value as Record<string, unknown>;
		return (
			'{' +
			Object.keys(obj)
				.sort()
				.map((key) => JSON.stringify(key) + ':' + canonical(obj[key]))
				.join(',') +
			'}'
		);
	}
	throw new Error('Invalid Kubernetes manifest JSON.');
}
export function manifestDigest(manifests: readonly Manifest[]) {
	return createHash('sha256').update(canonical(manifests)).digest('hex');
}

function validateAirgapScope(
	tenantId: string,
	config: AirgapDeploymentConfig,
	profile: AirgapApprovedProfile,
) {
	if (
		!tenantId ||
		!profile.clusterUid ||
		profile.clusterUid.length > 255 ||
		profile.tenantId !== tenantId ||
		profile.clusterName !== config.clusterName ||
		profile.namespace !== config.namespace ||
		profile.registryHost !== config.registryHost ||
		profile.secretsProvider !== config.secretsProvider ||
		!label(config.clusterName) ||
		config.clusterName.length > 40 ||
		!label(config.namespace) ||
		config.namespace === 'default' ||
		['kube-system', 'kube-public', 'kube-node-lease'].includes(config.namespace)
	)
		throw new Error('Unapproved or invalid air-gapped deployment profile.');
}

/** Build deterministic Kubernetes manifests; approval is a trusted server
 * profile, not an end-user declaration of FIPS or network compliance. These
 * manifests alone do not prove a deployed cluster or certified TLS runtime. */
export function buildAirgapManifests(
	tenantId: string,
	config: AirgapDeploymentConfig,
	profile: AirgapApprovedProfile,
) {
	validateAirgapScope(tenantId, config, profile);
	if (
		!safeHost(config.registryHost) ||
		['docker.io', 'ghcr.io', 'gcr.io', 'quay.io', 'registry-1.docker.io'].includes(
			config.registryHost.split(':')[0],
		) ||
		!/^([a-z0-9]+(?:[._-][a-z0-9]+)*\/)*[a-z0-9]+(?:[._-][a-z0-9]+)*$/.test(
			profile.imageRepository,
		) ||
		![
			profile.imageDigest,
			profile.fipsModuleEvidenceDigest,
			profile.tlsPolicyEvidenceDigest,
			profile.dedicatedNamespaceAttestationDigest,
		].every(digest) ||
		!Object.is(profile.multiMainLicensed, true) ||
		![profile.imagePullSecret, profile.tlsSecret, profile.caSecret, profile.secretStoreName].every(
			label,
		) ||
		!['SecretStore', 'ClusterSecretStore'].includes(profile.secretStoreKind) ||
		!['external-secrets.io/v1', 'external-secrets.io/v1beta1'].includes(profile.secretApiVersion) ||
		!profile.remoteSecretKey ||
		profile.remoteSecretKey.length > 255 ||
		!/^([a-zA-Z0-9_./:-]+)$/.test(profile.remoteSecretKey) ||
		!/^[a-zA-Z_:][a-zA-Z0-9_:]{0,127}$/.test(profile.queueMetricName) ||
		!Number.isSafeInteger(config.minReplicas) ||
		!Number.isSafeInteger(config.maxReplicas) ||
		config.minReplicas < 2 ||
		config.maxReplicas > 50 ||
		config.minReplicas > config.maxReplicas ||
		!Number.isSafeInteger(config.targetJobsPerWorker) ||
		config.targetJobsPerWorker < 1 ||
		config.targetJobsPerWorker > 1000
	)
		throw new Error('Unapproved or invalid air-gapped deployment profile.');
	for (const peer of [profile.dns, profile.postgres, profile.redis, profile.ingress])
		checkPeer(peer);
	const name = config.clusterName,
		namespace = config.namespace;
	const secret = name + '-runtime',
		account = name + '-runtime',
		main = name + '-main',
		worker = name + '-worker';
	const commonLabels = { 'app.kubernetes.io/instance': name, 'app.kubernetes.io/name': 'nrj8n' };
	const labels = (role: string) => ({ ...commonLabels, 'app.kubernetes.io/component': role });
	const image =
		config.registryHost + '/' + profile.imageRepository + '@sha256:' + profile.imageDigest;
	const metadata = (n: string) => ({ name: n, namespace });
	const secretKeys = [
		'DB_POSTGRESDB_HOST',
		'DB_POSTGRESDB_DATABASE',
		'DB_POSTGRESDB_USER',
		'DB_POSTGRESDB_PASSWORD',
		'DB_POSTGRESDB_SSL_CA',
		'QUEUE_BULL_REDIS_HOST',
		'QUEUE_BULL_REDIS_PASSWORD',
		'N8N_ENCRYPTION_KEY',
	];
	const env = [
		...secretKeys.map((key) => ({ name: key, valueFrom: { secretKeyRef: { name: secret, key } } })),
		...Object.entries({
			DB_TYPE: 'postgresdb',
			DB_POSTGRESDB_PORT: '5432',
			DB_POSTGRESDB_SSL_ENABLED: 'true',
			DB_POSTGRESDB_SSL_REJECT_UNAUTHORIZED: 'true',
			EXECUTIONS_MODE: 'queue',
			N8N_MULTI_MAIN_SETUP_ENABLED: 'true',
			QUEUE_BULL_REDIS_PORT: '6379',
			QUEUE_BULL_REDIS_TLS: 'true',
			QUEUE_BULL_REDIS_TLS_VALIDATE_CERTIFICATE: 'true',
			QUEUE_HEALTH_CHECK_ACTIVE: 'true',
			N8N_DIAGNOSTICS_ENABLED: 'false',
			N8N_VERSION_NOTIFICATIONS_ENABLED: 'false',
			N8N_VERSION_NOTIFICATIONS_WHATS_NEW_ENABLED: 'false',
			N8N_TEMPLATES_ENABLED: 'false',
			N8N_PERSONALIZATION_ENABLED: 'false',
			N8N_COMMUNITY_PACKAGES_ENABLED: 'false',
			N8N_PROTOCOL: 'https',
			N8N_SSL_KEY: '/var/run/nrj8n-tls/tls.key',
			N8N_SSL_CERT: '/var/run/nrj8n-tls/tls.crt',
			NODE_EXTRA_CA_CERTS: '/var/run/nrj8n-ca/ca.crt',
			N8N_METRICS: 'true',
		}).map(([name, value]) => ({ name, value })),
	];
	const deployment = (role: 'main' | 'worker'): Manifest => {
		const app = role === 'main' ? main : worker,
			selector = labels(role);
		const healthPort = 5678;
		return {
			apiVersion: 'apps/v1',
			kind: 'Deployment',
			metadata: metadata(app),
			spec: {
				...(role === 'main' ? { replicas: 2 } : {}),
				selector: { matchLabels: selector },
				strategy: { type: 'RollingUpdate', rollingUpdate: { maxUnavailable: 0, maxSurge: 1 } },
				template: {
					metadata: { labels: selector },
					spec: {
						serviceAccountName: account,
						automountServiceAccountToken: false,
						enableServiceLinks: false,
						securityContext: {
							runAsNonRoot: true,
							runAsUser: 1000,
							runAsGroup: 1000,
							fsGroup: 1000,
							seccompProfile: { type: 'RuntimeDefault' },
						},
						imagePullSecrets: [{ name: profile.imagePullSecret }],
						terminationGracePeriodSeconds: 120,
						affinity: {
							podAntiAffinity: {
								preferredDuringSchedulingIgnoredDuringExecution: [
									{
										weight: 100,
										podAffinityTerm: {
											labelSelector: { matchLabels: selector },
											topologyKey: 'kubernetes.io/hostname',
										},
									},
								],
							},
						},
						containers: [
							{
								name: 'nrj8n',
								image,
								imagePullPolicy: 'IfNotPresent',
								args: [role === 'main' ? 'start' : 'worker'],
								env,
								ports: [{ name: 'https', containerPort: healthPort, protocol: 'TCP' }],
								securityContext: {
									allowPrivilegeEscalation: false,
									readOnlyRootFilesystem: true,
									capabilities: { drop: ['ALL'] },
								},
								resources: {
									requests: { cpu: '500m', memory: '512Mi' },
									limits: { cpu: '2', memory: '2Gi' },
								},
								livenessProbe: {
									httpGet: {
										path: '/healthz',
										port: healthPort,
										scheme: role === 'main' ? 'HTTPS' : 'HTTP',
									},
									initialDelaySeconds: 15,
									periodSeconds: 10,
								},
								readinessProbe: {
									httpGet: {
										path: '/healthz/readiness',
										port: healthPort,
										scheme: role === 'main' ? 'HTTPS' : 'HTTP',
									},
									initialDelaySeconds: 5,
									periodSeconds: 5,
								},
								volumeMounts: [
									{ name: 'home', mountPath: '/home/node/.n8n' },
									{ name: 'tmp', mountPath: '/tmp' },
									{ name: 'tls', mountPath: '/var/run/nrj8n-tls', readOnly: true },
									{ name: 'ca', mountPath: '/var/run/nrj8n-ca', readOnly: true },
								],
							},
						],
						volumes: [
							{ name: 'home', emptyDir: {} },
							{ name: 'tmp', emptyDir: {} },
							{ name: 'tls', secret: { secretName: profile.tlsSecret } },
							{ name: 'ca', secret: { secretName: profile.caSecret } },
						],
					},
				},
			},
		};
	};
	const manifests: Manifest[] = [
		{
			apiVersion: 'v1',
			kind: 'Namespace',
			metadata: { name: namespace, labels: { 'pod-security.kubernetes.io/enforce': 'restricted' } },
		},
		{
			apiVersion: 'v1',
			kind: 'ServiceAccount',
			metadata: metadata(account),
			automountServiceAccountToken: false,
		},
		{
			apiVersion: 'networking.k8s.io/v1',
			kind: 'NetworkPolicy',
			metadata: metadata(name + '-default-deny'),
			spec: { podSelector: {}, policyTypes: ['Ingress', 'Egress'] },
		},
		{
			apiVersion: 'networking.k8s.io/v1',
			kind: 'NetworkPolicy',
			metadata: metadata(name + '-runtime-egress'),
			spec: {
				podSelector: { matchLabels: commonLabels },
				policyTypes: ['Egress'],
				egress: [
					{
						to: [peerSelector(profile.dns)],
						ports: [
							{ protocol: 'UDP', port: 53 },
							{ protocol: 'TCP', port: 53 },
						],
					},
					{ to: [peerSelector(profile.postgres)], ports: [{ protocol: 'TCP', port: 5432 }] },
					{ to: [peerSelector(profile.redis)], ports: [{ protocol: 'TCP', port: 6379 }] },
				],
			},
		},
		{
			apiVersion: 'networking.k8s.io/v1',
			kind: 'NetworkPolicy',
			metadata: metadata(name + '-main-ingress'),
			spec: {
				podSelector: { matchLabels: labels('main') },
				policyTypes: ['Ingress'],
				ingress: [
					{ from: [peerSelector(profile.ingress)], ports: [{ protocol: 'TCP', port: 5678 }] },
				],
			},
		},
		{
			apiVersion: profile.secretApiVersion,
			kind: 'ExternalSecret',
			metadata: metadata(secret),
			spec: {
				refreshInterval: '5m',
				secretStoreRef: { kind: profile.secretStoreKind, name: profile.secretStoreName },
				target: { name: secret, creationPolicy: 'Owner' },
				data: secretKeys.map((key) => ({
					secretKey: key,
					remoteRef: { key: profile.remoteSecretKey, property: key },
				})),
			},
		},
		deployment('main'),
		deployment('worker'),
		{
			apiVersion: 'v1',
			kind: 'Service',
			metadata: metadata(main),
			spec: {
				type: 'ClusterIP',
				selector: labels('main'),
				ports: [{ name: 'https', port: 443, targetPort: 5678, protocol: 'TCP' }],
			},
		},
		{
			apiVersion: 'autoscaling/v2',
			kind: 'HorizontalPodAutoscaler',
			metadata: metadata(worker),
			spec: {
				scaleTargetRef: { apiVersion: 'apps/v1', kind: 'Deployment', name: worker },
				minReplicas: config.minReplicas,
				maxReplicas: config.maxReplicas,
				metrics: [
					{
						type: 'External',
						external: {
							metric: {
								name: profile.queueMetricName,
								selector: { matchLabels: { namespace, cluster: name } },
							},
							target: { type: 'AverageValue', averageValue: String(config.targetJobsPerWorker) },
						},
					},
				],
				behavior: {
					scaleDown: {
						stabilizationWindowSeconds: 300,
						policies: [{ type: 'Pods', value: 2, periodSeconds: 60 }],
						selectPolicy: 'Min',
					},
					scaleUp: {
						stabilizationWindowSeconds: 30,
						policies: [{ type: 'Pods', value: 5, periodSeconds: 30 }],
						selectPolicy: 'Max',
					},
				},
			},
		},
		...['main', 'worker'].map((role) => ({
			apiVersion: 'policy/v1',
			kind: 'PodDisruptionBudget',
			metadata: metadata(name + '-' + role),
			spec: { minAvailable: 1, selector: { matchLabels: labels(role) } },
		})),
	];
	return { manifests, digest: manifestDigest(manifests), image };
}

export interface AirgapReceipt {
	tenantId: string;
	clusterName: string;
	namespace: string;
	operationId: string;
	manifestDigest: string;
	receiptId: string;
	clusterUid: string;
	imageDigest: string;
	fipsModuleEvidenceDigest: string;
	tlsPolicyEvidenceDigest: string;
	dedicatedNamespaceAttestationDigest: string;
	networkPolicyEnforced: boolean;
	secretReady: boolean;
	mainReadyReplicas: number;
	workerReadyReplicas: number;
	observedAtMs: number;
	deploymentStartedAtMs: number;
}
function validateAirgapReceiptIdentity(
	expected: {
		tenantId: string;
		operationId: string;
		config: AirgapDeploymentConfig;
		profile: AirgapApprovedProfile;
		manifestDigest: string;
	},
	actual: AirgapReceipt,
) {
	const { config, profile } = expected;
	if (
		!actual ||
		actual.tenantId !== expected.tenantId ||
		actual.operationId !== expected.operationId ||
		actual.clusterName !== config.clusterName ||
		actual.namespace !== config.namespace ||
		actual.manifestDigest !== expected.manifestDigest ||
		actual.imageDigest !== profile.imageDigest ||
		actual.fipsModuleEvidenceDigest !== profile.fipsModuleEvidenceDigest ||
		actual.tlsPolicyEvidenceDigest !== profile.tlsPolicyEvidenceDigest ||
		!actual.receiptId ||
		actual.clusterUid !== profile.clusterUid ||
		actual.receiptId.length > 255 ||
		actual.clusterUid.length > 255 ||
		actual.dedicatedNamespaceAttestationDigest !== profile.dedicatedNamespaceAttestationDigest ||
		!Object.is(actual.networkPolicyEnforced, true) ||
		!Object.is(actual.secretReady, true)
	)
		throw new Error('Airgap deployment receipt is incomplete, stale or mismatched.');
}
export function verifyAirgapReceipt(
	expected: {
		tenantId: string;
		operationId: string;
		config: AirgapDeploymentConfig;
		profile: AirgapApprovedProfile;
		manifestDigest: string;
	},
	actual: AirgapReceipt,
	now: number,
) {
	const { config } = expected;
	validateAirgapReceiptIdentity(expected, actual);
	if (
		!Number.isSafeInteger(actual.mainReadyReplicas) ||
		actual.mainReadyReplicas < 2 ||
		!Number.isSafeInteger(actual.workerReadyReplicas) ||
		actual.workerReadyReplicas < config.minReplicas ||
		actual.workerReadyReplicas > config.maxReplicas ||
		!Number.isSafeInteger(actual.observedAtMs) ||
		!Number.isSafeInteger(actual.deploymentStartedAtMs) ||
		actual.deploymentStartedAtMs < 1 ||
		actual.observedAtMs < actual.deploymentStartedAtMs ||
		actual.observedAtMs > now ||
		now - actual.observedAtMs > 60_000
	)
		throw new Error('Airgap deployment receipt is incomplete, stale or mismatched.');
	const durationMs = actual.observedAtMs - actual.deploymentStartedAtMs;
	return {
		receiptId: actual.receiptId,
		clusterUid: actual.clusterUid,
		workerReadyReplicas: actual.workerReadyReplicas,
		mainReadyReplicas: actual.mainReadyReplicas,
		durationMs,
		underTenMinutes: durationMs < 600_000,
		observedAtMs: actual.observedAtMs,
		receiptDigest: createHash('sha256').update(canonical(actual)).digest('hex'),
	};
}
