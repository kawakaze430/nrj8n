import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	archiveFederatedRolloutTransaction,
	createNrj8nQueryExecutor,
	dispatchFederatedTarget,
	type FederatedMeshPayload,
	type MeshAuthority,
	type MeshDeployAdapter,
	Nrj8nMutationCoordinator,
	PostgresBatch16FeatureRepository,
	PostgresNrj8nOutbox,
	queueFederatedRolloutTransaction,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

describe('F76 actual durable per-client rollout receipts', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('enforces tenant grants, real receipt identity, idempotency and receipt-linked billing intent', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			principal = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' };
		const prefix = Container.get(DatabaseConfig).tablePrefix,
			coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
		const template = {
			agencyId: 'agency',
			ownerTenantId: tenantId,
			slug: 'workflow',
			version: '1.0.0',
			artifactRef: 'artifact',
			artifactDigest: 'a'.repeat(64),
			policyDigest: 'b'.repeat(64),
		};
		const clientIds = { a: randomUUID(), b: randomUUID() };
		const applied = new Set<string>();
		let revoked = false;
		const authority: MeshAuthority = {
			authorizeAgency: async (actor, agency) => actor.tenantId === tenantId && agency === 'agency',
			resolveTemplate: async () => template,
			resolveTargets: async (_actor, _agency, _template, ids) =>
				ids
					.filter((id) => !revoked && Object.hasOwn(clientIds, id))
					.map((id) => ({
						workspaceId: id,
						targetTenantId: clientIds[id as 'a' | 'b'],
						grantId: `grant-${id}`,
						grantVersion: 'v1',
						expectedCurrentVersion: applied.has(id) ? '1.0.0' : null,
						expectedCurrentDigest: applied.has(id) ? template.artifactDigest : null,
						billingAgreementRef: `agreement-${id}`,
					})),
		};
		const input = {
			agencyId: 'agency',
			templateSlug: 'workflow',
			templateVersion: '1.0.0',
			expectedTemplateDigest: template.artifactDigest,
			targetWorkspaceIds: ['a', 'b'],
			billingPassThroughEnabled: true,
		};
		await expect(
			queueFederatedRolloutTransaction(
				coordinator,
				principal,
				'bad',
				{ ...input, targetWorkspaceIds: ['unknown'] },
				authority,
			),
		).rejects.toMatchObject({ code: 'MESH_TARGET_DENIED' });
		const created = await Promise.all(
			Array.from(
				{ length: 3 },
				async () =>
					await queueFederatedRolloutTransaction(coordinator, principal, 'one', input, authority),
			),
		);
		expect(created.filter((x) => !x.deduplicated)).toHaveLength(1);
		const id = created[0].result.meshId;
		expect(created[0].result.syncedWorkspaceCount).toBe(0);
		await expect(
			queueFederatedRolloutTransaction(
				coordinator,
				principal,
				'one',
				{ ...input, targetWorkspaceIds: ['a'] },
				authority,
			),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		await expect(
			queueFederatedRolloutTransaction(coordinator, principal, 'pending', input, authority),
		).rejects.toMatchObject({ code: 'MESH_TARGET_PENDING' });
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
			const repo = new PostgresBatch16FeatureRepository<FederatedMeshPayload>(
				db,
				'nrj8n_federated_mesh_f76',
			);
			expect((await repo.findById(tenantId, id))?.payload).toMatchObject({
				meshStatus: 'rolling_out',
				syncedWorkspaceCount: 0,
				completedLatencyMs: null,
			});
			expect(await repo.findById(randomUUID(), id)).toBeNull();
			const ops = new Map<string, string>();
			let calls = 0;
			const deploy: MeshDeployAdapter = async (request) => {
				calls += 1;
				expect(request.agencyTenantId).toBe(tenantId);
				expect(request.target.targetTenantId).toBe(
					clientIds[request.target.workspaceId as 'a' | 'b'],
				);
				if (ops.has(request.target.workspaceId))
					expect(request.operationId).toBe(ops.get(request.target.workspaceId));
				ops.set(request.target.workspaceId, request.operationId);
				applied.add(request.target.workspaceId);
				return {
					operationId: request.operationId,
					targetTenantId: calls === 1 ? 'wrong-tenant' : request.target.targetTenantId,
					workspaceId: request.target.workspaceId,
					grantId: request.target.grantId,
					grantVersion: request.target.grantVersion,
					templateVersion: request.template.version,
					artifactDigest: request.template.artifactDigest,
					policyDigest: request.template.policyDigest,
					applied: true,
					receiptId: `receipt-${request.target.workspaceId}`,
				};
			};
			revoked = true;
			await dispatchFederatedTarget(db, coordinator, worker, authority, deploy);
			expect(calls).toBe(0);
			revoked = false;
			await dispatchFederatedTarget(db, coordinator, worker, authority, deploy);
			expect((await repo.findById(tenantId, id))?.payload.syncedWorkspaceCount).toBe(0);
			for (let attempt = 0; attempt < 8; attempt += 1) {
				await sleep(1100);
				await dispatchFederatedTarget(db, coordinator, worker, authority, deploy);
				if ((await repo.findById(tenantId, id))?.payload.syncedWorkspaceCount === 2) break;
			}
			const saved = await repo.findById(tenantId, id);
			expect(saved?.payload).toMatchObject({ meshStatus: 'synced', syncedWorkspaceCount: 2 });
			expect(typeof saved?.payload.completedLatencyMs).toBe('number');
			expect(calls).toBe(3);
			expect(ops.size).toBe(2);
			const billing = await new PostgresNrj8nOutbox(db).claim(
				tenantId,
				10,
				30,
				'nrj8n.mesh.billing-intent',
			);
			expect(billing).toHaveLength(2);
			expect(JSON.stringify(billing)).toContain('agreement-a');
			expect(JSON.stringify(billing)).toContain('agreement-b');
			expect(
				(await queueFederatedRolloutTransaction(coordinator, principal, 'one', input, authority))
					.deduplicated,
			).toBe(true);
			if (!saved) throw new Error('Missing rollout');
			expect(
				(
					await archiveFederatedRolloutTransaction(
						db,
						coordinator,
						principal,
						id,
						'archive',
						{ version: saved.version, action: 'archive' },
						authority,
					)
				).result.status,
			).toBe('archived');
			await expect(repo.deleteById(tenantId, id)).rejects.toThrow(
				'Mesh rollout history is immutable',
			);
		}
	});
	it('reserves 100 actual isolated target intents with zero fabricated sync count', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			principal = { tenantId, actorId: 'owner' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const ids = Array.from({ length: 100 }, (_, i) => `workspace-${i}`);
		const tenants = new Map(ids.map((id) => [id, randomUUID()]));
		const template = {
			agencyId: 'agency',
			ownerTenantId: tenantId,
			slug: 'workflow',
			version: '1.0.0',
			artifactRef: 'artifact',
			artifactDigest: 'a'.repeat(64),
			policyDigest: 'b'.repeat(64),
		};
		const authority: MeshAuthority = {
			authorizeAgency: async (actor) => actor.tenantId === tenantId,
			resolveTemplate: async () => template,
			resolveTargets: async (_actor, _agency, _template, workspaceIds) =>
				workspaceIds.map((workspaceId) => ({
					workspaceId,
					targetTenantId: tenants.get(workspaceId),
					grantId: `grant-${workspaceId}`,
					grantVersion: 'v1',
					expectedCurrentVersion: null,
					expectedCurrentDigest: null,
					billingAgreementRef: null,
				})),
		};
		const result = await queueFederatedRolloutTransaction(
			coordinator,
			principal,
			'bulk',
			{
				agencyId: 'agency',
				templateSlug: 'workflow',
				templateVersion: '1.0.0',
				expectedTemplateDigest: template.artifactDigest,
				targetWorkspaceIds: ids,
				billingPassThroughEnabled: false,
			},
			authority,
		);
		expect(result.result).toMatchObject({
			targetCount: 100,
			syncedWorkspaceCount: 0,
			meshStatus: 'rolling_out',
		});
		const runner = source.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, prefix);
			const claims = await new PostgresNrj8nOutbox(db).claim(
				tenantId,
				100,
				60,
				'nrj8n.mesh.rollout',
			);
			expect(claims).toHaveLength(100);
			expect(new Set(claims.map((claim) => claim.id)).size).toBe(100);
		} finally {
			await runner.release();
		}
	}, 120_000);
});
