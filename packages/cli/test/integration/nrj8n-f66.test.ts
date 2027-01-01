import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID, createHash } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	SubworkflowRegistryService,
	type RegistryAuthority,
	type VerifiedPackageArtifact,
} from 'n8n-core';

describe('F66 immutable package versions and caller pins', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('verifies OCI bytes, keeps exact versions, rolls back 105 own callers and isolates public consumers', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			other = { tenantId: randomUUID(), actorId: 'consumer' },
			denied = { tenantId, actorId: 'denied' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const digest = (b: Buffer) => 'sha256:' + createHash('sha256').update(b).digest('hex');
		const target = { ownerTenantId: tenantId, packageName: 'workflow-package' };
		function artifact(semver: string): VerifiedPackageArtifact {
			const workflowBytes = Buffer.from(
				JSON.stringify({ nodes: [{ id: 'node', name: 'node', type: 'test', version: semver }] }),
			);
			const workflowDigest = digest(workflowBytes);
			const manifestBytes = Buffer.from(
				JSON.stringify({
					schemaVersion: 2,
					mediaType: 'application/vnd.oci.image.manifest.v1+json',
					config: { digest: 'sha256:' + 'a'.repeat(64) },
					layers: [
						{
							digest: workflowDigest,
							size: workflowBytes.length,
							mediaType: 'application/vnd.nrj8n.workflow+json',
						},
					],
				}),
			);
			return {
				...target,
				semver,
				visibility: 'public_marketplace',
				workflowBytes,
				workflowDigest,
				manifestBytes,
				manifestDigest: digest(manifestBytes),
				revisionDigest: createHash('sha256').update(semver).digest('hex'),
				receiptId: 'receipt-' + semver,
			};
		}
		const a = artifact('1.4.2'),
			b = artifact('2.0.0'),
			artifacts = new Map([
				[a.manifestDigest, a],
				[b.manifestDigest, b],
			]);
		let corrupt = false;
		const authority: RegistryAuthority = {
			authorize: async (principal, requested, action) =>
				principal.actorId !== 'denied' &&
				requested.ownerTenantId === tenantId &&
				requested.packageName === target.packageName &&
				(action.startsWith('publish') ? principal.tenantId === tenantId : true),
			authorizeCaller: async (principal, caller) =>
				principal.actorId !== 'denied' && caller.startsWith('caller-'),
			readArtifact: async (_principal, request) => {
				const found = artifacts.get(request.manifestDigest);
				return found && corrupt
					? { ...found, workflowBytes: Buffer.from('tampered') }
					: (found ?? null);
			},
			verifyRevision: async (_principal, request) =>
				[a, b].some(
					(v) =>
						v.revisionDigest === request.revisionDigest &&
						v.workflowDigest === request.workflowDigest,
				),
		};
		const service = new SubworkflowRegistryService(db, coordinator, authority);
		const input = (v: VerifiedPackageArtifact) => ({
			packageName: target.packageName,
			visibility: v.visibility,
			semver: v.semver,
			manifestDigest: v.manifestDigest,
			revisionDigest: v.revisionDigest,
		});
		await expect(service.create(denied, 'denied', input(a))).rejects.toMatchObject({
			code: 'SUBWORKFLOW_FORBIDDEN',
		});
		await service.create(p, 'publish-a', input(a));
		expect((await service.create(p, 'publish-a', input(a))).deduplicated).toBe(true);
		await expect(service.create(p, 'publish-a', input(b))).rejects.toMatchObject({
			code: 'IDEMPOTENCY_PAYLOAD_CONFLICT',
		});
		for (let i = 0; i < 105; i++)
			await service.pin(p, 'pin-' + i, {
				...target,
				callerWorkflowId: 'caller-' + i,
				semver: '1.4.2',
				expectedVersion: 0,
			});
		await service.pin(other, 'external-pin', {
			...target,
			callerWorkflowId: 'caller-external',
			semver: '1.4.2',
			expectedVersion: 0,
		});
		await service.create(p, 'publish-b', input(b));
		const alerts = new PostgresNrj8nOutbox(db);
		expect(await alerts.claim(tenantId, 10, 30, 'nrj8n.package.update-available')).toHaveLength(1);
		expect(
			await alerts.claim(other.tenantId, 10, 30, 'nrj8n.package.update-available'),
		).toHaveLength(1);
		expect(await service.resolve(p, { ...target, callerWorkflowId: 'caller-0' })).toMatchObject({
			semver: '1.4.2',
			manifestDigest: a.manifestDigest,
		});
		for (let i = 0; i < 105; i++)
			await service.pin(p, 'upgrade-' + i, {
				...target,
				callerWorkflowId: 'caller-' + i,
				semver: '2.0.0',
				expectedVersion: 1,
			});
		await service.pin(other, 'external-upgrade', {
			...target,
			callerWorkflowId: 'caller-external',
			semver: '2.0.0',
			expectedVersion: 1,
		});
		const generation = await service.getCallerGeneration(p, target);
		expect(generation).toBe(210);
		const request = { ...target, targetSemver: '1.4.2', expectedGeneration: generation };
		const rolled = await service.update(p, 'rollback', request);
		expect(rolled.result).toMatchObject({ updated: 105, semver: '1.4.2', generation: 211 });
		expect((await service.update(p, 'rollback', request)).deduplicated).toBe(true);
		await expect(service.update(p, 'stale', request)).rejects.toMatchObject({
			code: 'SUBWORKFLOW_GENERATION_CONFLICT',
		});
		for (let i = 0; i < 105; i++)
			expect(
				await service.resolve(p, { ...target, callerWorkflowId: 'caller-' + i }),
			).toMatchObject({ semver: '1.4.2', manifestDigest: a.manifestDigest, pinVersion: 3 });
		expect(
			await service.resolve(other, { ...target, callerWorkflowId: 'caller-external' }),
		).toMatchObject({ semver: '2.0.0', manifestDigest: b.manifestDigest });
		await expect(
			service.resolve(denied, { ...target, callerWorkflowId: 'caller-0' }),
		).rejects.toMatchObject({ code: 'SUBWORKFLOW_FORBIDDEN' });
		corrupt = true;
		await expect(service.resolve(p, { ...target, callerWorkflowId: 'caller-0' })).rejects.toThrow(
			'Artifact digest mismatch',
		);
	}, 120000);
});
