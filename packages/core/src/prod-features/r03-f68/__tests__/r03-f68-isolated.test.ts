import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-14/features/r03-f68-airgap-k8s-operator';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F68 (airgap-k8s-operator) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000016800-CreateNrj8nR03F68Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_airgap_k8s_operator_f68');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-14/features/r03-f68-airgap-k8s-operator.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F68 actual manifest generation and observed readiness', () => {
	const config = {
		clusterName: 'cluster-a',
		namespace: 'airgap-a',
		registryHost: 'registry.internal:5000',
		secretsProvider: 'hashicorp_vault' as const,
		minReplicas: 2,
		maxReplicas: 50,
		targetJobsPerWorker: 25,
	};
	const peer = (namespace: string, labelValue: string) => ({
		namespace,
		labelKey: 'app',
		labelValue,
	});
	const profile: FeatureModule.AirgapApprovedProfile = {
		tenantId: 'tenant-a',
		clusterUid: 'cluster-uid',
		clusterName: config.clusterName,
		namespace: config.namespace,
		registryHost: config.registryHost,
		imageRepository: 'nrj8n/runtime',
		imageDigest: 'a'.repeat(64),
		fipsModuleEvidenceDigest: 'b'.repeat(64),
		tlsPolicyEvidenceDigest: 'c'.repeat(64),
		dedicatedNamespaceAttestationDigest: 'd'.repeat(64),
		multiMainLicensed: true,
		imagePullSecret: 'registry-secret',
		tlsSecret: 'tls-cert',
		caSecret: 'ca-cert',
		secretStoreName: 'vault-store',
		secretStoreKind: 'SecretStore',
		secretApiVersion: 'external-secrets.io/v1',
		secretsProvider: config.secretsProvider,
		remoteSecretKey: 'nrj8n/runtime',
		dns: peer('kube-system', 'dns'),
		postgres: peer('data', 'postgres'),
		redis: peer('data', 'redis'),
		ingress: peer('ingress', 'gateway'),
		queueMetricName: 'nrj8n_queue_depth',
	};
	it('generates deterministic actual pinned deployments, HPA, network policy and external secret refs', () => {
		const plan = FeatureModule.buildAirgapManifests('tenant-a', config, profile);
		expect(plan.manifests).toHaveLength(12);
		expect(plan.digest).toBe(
			FeatureModule.buildAirgapManifests('tenant-a', config, profile).digest,
		);
		expect(plan.image).toBe(config.registryHost + '/nrj8n/runtime@sha256:' + profile.imageDigest);
		expect(plan.manifests).toEqual(
			expect.arrayContaining([
				expect.objectContaining({
					kind: 'HorizontalPodAutoscaler',
					spec: expect.objectContaining({ minReplicas: 2, maxReplicas: 50 }),
				}),
				expect.objectContaining({ kind: 'ExternalSecret' }),
				expect.objectContaining({ kind: 'NetworkPolicy' }),
			]),
		);
		expect(() => FeatureModule.buildAirgapManifests('other', config, profile)).toThrow();
		expect(() =>
			FeatureModule.buildAirgapManifests(
				'tenant-a',
				{ ...config, registryHost: 'docker.io' },
				{ ...profile, registryHost: 'docker.io' },
			),
		).toThrow();
		expect(
			FeatureModule.CreateAirgapK8sSchema.safeParse({ ...config, deployDurationSeconds: 100 })
				.success,
		).toBe(false);
	});
	it('requires actual scoped observation and does not accept declared healthy status', () => {
		const now = Date.now(),
			plan = FeatureModule.buildAirgapManifests('tenant-a', config, profile);
		const expected = {
			tenantId: 'tenant-a',
			operationId: 'op',
			config,
			profile,
			manifestDigest: plan.digest,
		};
		const receipt: FeatureModule.AirgapReceipt = {
			tenantId: 'tenant-a',
			clusterName: config.clusterName,
			namespace: config.namespace,
			operationId: 'op',
			manifestDigest: plan.digest,
			receiptId: 'receipt',
			clusterUid: profile.clusterUid,
			imageDigest: profile.imageDigest,
			fipsModuleEvidenceDigest: profile.fipsModuleEvidenceDigest,
			tlsPolicyEvidenceDigest: profile.tlsPolicyEvidenceDigest,
			dedicatedNamespaceAttestationDigest: profile.dedicatedNamespaceAttestationDigest,
			networkPolicyEnforced: true,
			secretReady: true,
			mainReadyReplicas: 2,
			workerReadyReplicas: 50,
			observedAtMs: now,
			deploymentStartedAtMs: now - 300000,
		};
		expect(FeatureModule.verifyAirgapReceipt(expected, receipt, now)).toMatchObject({
			durationMs: 300000,
			workerReadyReplicas: 50,
			underTenMinutes: true,
		});
		expect(() =>
			FeatureModule.verifyAirgapReceipt(
				expected,
				{ ...receipt, networkPolicyEnforced: false },
				now,
			),
		).toThrow();
		expect(() =>
			FeatureModule.verifyAirgapReceipt(expected, { ...receipt, clusterUid: 'wrong' }, now),
		).toThrow();
		expect(() =>
			FeatureModule.verifyAirgapReceipt(expected, { ...receipt, secretReady: false }, now),
		).toThrow();
	});
});
