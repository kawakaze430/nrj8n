import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	AirgapK8sOperatorService,
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	type AirgapAuthorizer,
	type AirgapApprovedProfile,
	type AirgapProfileProvider,
	type AirgapObservationProvider,
	type AirgapReceipt,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F68 airgap plan state and verified cluster observations', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('generates scoped manifests, deduplicates plans and requires a current observation before ready', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			observer = { tenantId, actorId: 'observer' };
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
		const profile: AirgapApprovedProfile = {
			tenantId,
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
		let available = true,
			profileChanged = false;
		const authorize: AirgapAuthorizer = async (p, cluster, namespace, action) =>
			Promise.resolve(
				p.tenantId === tenantId &&
					cluster === config.clusterName &&
					namespace === config.namespace &&
					(p.actorId === 'owner'
						? action !== 'record_observation'
						: p.actorId === 'observer' && action === 'record_observation'),
			);
		const resolveProfile: AirgapProfileProvider = async (p) =>
			Promise.resolve(
				available && p.tenantId === tenantId
					? {
							...profile,
							tlsPolicyEvidenceDigest: profileChanged
								? 'e'.repeat(64)
								: profile.tlsPolicyEvidenceDigest,
						}
					: null,
			);
		const receipts = new Map<string, AirgapReceipt>();
		const readObservation: AirgapObservationProvider = async (p, uid, _op, receiptId) =>
			Promise.resolve(
				p.tenantId === tenantId && uid === profile.clusterUid
					? (receipts.get(receiptId) ?? null)
					: null,
			);
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const queryRunner = source.createQueryRunner();
					try {
						return await queryRunner.query(sql, params, useStructuredResult);
					} finally {
						await queryRunner.release();
					}
				},
			},
			prefix,
		);
		{
			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
			const service = new AirgapK8sOperatorService(
				db,
				coordinator,
				authorize,
				resolveProfile,
				readObservation,
			);
			available = false;
			await expect(service.create(owner, 'bad', config)).rejects.toMatchObject({
				code: 'AIRGAP_PROFILE_REQUIRED',
			});
			available = true;
			const created = await Promise.all(
				Array.from({ length: 3 }, async () => await service.create(owner, 'create', config)),
			);
			expect(created.filter((r) => !r.deduplicated)).toHaveLength(1);
			const first = created[0].result,
				id = first.id;
			expect(first).toMatchObject({ status: 'planned', observation: null });
			await expect(
				service.create(owner, 'create', { ...config, maxReplicas: 25 }),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			await expect(service.create(owner, 'another', config)).rejects.toMatchObject({
				code: 'AIRGAP_PLAN_EXISTS',
			});
			expect(await service.getById({ tenantId: randomUUID(), actorId: 'owner' }, id)).toBeNull();
			const plan = await service.getById(owner, id);
			expect(plan?.manifestJson).toHaveLength(12);
			expect(plan?.observationFresh).toBe(false);
			await expect(
				service.update(owner, id, 'unauthorized', {
					action: 'record_observation',
					version: 1,
					receiptId: 'receipt',
				}),
			).rejects.toMatchObject({ code: 'AIRGAP_ACCESS_DENIED' });
			await expect(
				service.update(observer, id, 'missing', {
					action: 'record_observation',
					version: 1,
					receiptId: 'missing',
				}),
			).rejects.toMatchObject({ code: 'AIRGAP_RECEIPT_MISSING' });
			const now = Date.now();
			const receipt: AirgapReceipt = {
				tenantId,
				clusterName: config.clusterName,
				namespace: config.namespace,
				operationId: first.operationId,
				manifestDigest: first.manifestDigest,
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
			receipts.set('bad', { ...receipt, receiptId: 'bad', secretReady: false });
			await expect(
				service.update(observer, id, 'bad', {
					action: 'record_observation',
					version: 1,
					receiptId: 'bad',
				}),
			).rejects.toThrow('Airgap deployment receipt is incomplete');
			receipts.set('receipt', receipt);
			profileChanged = true;
			await expect(
				service.update(observer, id, 'changed', {
					action: 'record_observation',
					version: 1,
					receiptId: 'receipt',
				}),
			).rejects.toMatchObject({ code: 'AIRGAP_PROFILE_CHANGED' });
			profileChanged = false;
			const observed = await service.update(observer, id, 'record', {
				action: 'record_observation',
				version: 1,
				receiptId: 'receipt',
			});
			expect(observed?.result).toMatchObject({
				status: 'observed_ready',
				observation: { workerReadyReplicas: 50, durationMs: 300000, underTenMinutes: true },
			});
			expect(
				(
					await service.update(observer, id, 'record', {
						action: 'record_observation',
						version: 1,
						receiptId: 'receipt',
					})
				)?.deduplicated,
			).toBe(true);
			const replanned = await service.update(owner, id, 'replan', {
				action: 'replan',
				version: 2,
				minReplicas: 2,
				maxReplicas: 20,
				targetJobsPerWorker: 30,
			});
			expect(replanned?.result).toMatchObject({ status: 'planned', observation: null });
			expect(replanned?.result.operationId).not.toBe(first.operationId);
			await expect(
				service.update(observer, id, 'stale', {
					action: 'record_observation',
					version: 3,
					receiptId: 'receipt',
				}),
			).rejects.toThrow('Airgap deployment receipt is incomplete');
			expect((await service.delete(owner, id, 'archive', 3))?.result.status).toBe('archived');
			const table = '"' + (prefix + 'nrj8n_airgap_receipts_f68').replace(/"/g, '""') + '"';
			expect(
				(
					await db.query(`SELECT receipt_id FROM ${table} WHERE tenant_id=$1 AND plan_id=$2`, [
						tenantId,
						id,
					])
				).rowCount,
			).toBe(1);
			await expect(
				db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND plan_id=$2`, [tenantId, id]),
			).rejects.toThrow('Airgap observation history is immutable');
		}
	});
});
