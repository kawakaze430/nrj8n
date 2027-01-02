import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	EmbeddedAnalyticsService,
	type EmbeddedAnalyticsPayload,
	PostgresBatch5FeatureRepository,
	PostgresUsageLedgerRepository,
} from 'n8n-core';
import { generateKeyPairSync } from 'node:crypto';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-analytics-grant'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));

const input = {
	dashboardName: 'R37 dashboard',
	datasetId: 'r37-dataset',
	allowedOrigins: ['https://analytics.example.test'],
	widgetSlugs: ['sales'],
	embedTtlSeconds: 300,
};
const route = (projectId: string) => `/nrj8n/projects/${projectId}/embedded-analytics-grants`;

describe('F23 native R37 grant metadata and RS256 security', () => {
	it('requires the authorized project and rejects identity spoofing', async () => {
		const [member, stranger, owner] = await Promise.all([
			createMember(),
			createMember(),
			createOwner(),
		]);
		const project = await createTeamProject(undefined, member);
		expect((await testServer.authlessAgent.get(route(project.id))).status).toBe(401);
		expect((await testServer.authAgentFor(stranger).get(route(project.id))).status).toBe(403);
		const spoofed = await testServer
			.authAgentFor(owner)
			.get(route(project.id))
			.set('x-tenant-id', 'spoofed');
		expect(spoofed.status).toBe(403);
	});

	it('registers a paused grant transactionally and cannot mint without R37 authorization', async () => {
		const owner = await createOwner();
		const [project, other] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		const agent = testServer.authAgentFor(owner);
		const dataSource = Container.get(DataSource);
		if (dataSource.options.type !== 'postgres') {
			const unavailable = await agent
				.post(route(project.id))
				.set('Idempotency-Key', 'one')
				.send(input);
			expect(unavailable.status).toBe(503);
			return;
		}
		const responses = await Promise.all(
			Array.from(
				{ length: 4 },
				async () =>
					await testServer
						.authAgentFor(owner)
						.post(route(project.id))
						.set('Idempotency-Key', 'one')
						.send(input),
			),
		);
		expect(responses.filter((response) => response.status === 201)).toHaveLength(1);
		expect(responses.filter((response) => response.status === 200)).toHaveLength(3);
		const id = String(responses[0].body.data.grantId);
		expect(new Set(responses.map((response) => response.body.data.grantId)).size).toBe(1);
		const read = await agent.get(`${route(project.id)}/${id}`);
		expect(read.body.data).toMatchObject({
			status: 'paused',
			embedAvailable: false,
			renderLatencyMs: null,
			slaCompliant: null,
		});
		expect(read.body.data).not.toHaveProperty('embedJwtPreview');
		expect((await agent.get(`${route(other.id)}/${id}`)).status).toBe(404);
		expect((await agent.post(`${route(project.id)}/${id}/token`)).status).toBe(503);
		const activate = await agent
			.patch(`${route(project.id)}/${id}`)
			.set('Idempotency-Key', 'activate')
			.send({ status: 'active', version: 1 });
		expect(activate.status).toBe(403);
		const revoke = await agent
			.patch(`${route(project.id)}/${id}`)
			.set('Idempotency-Key', 'revoke')
			.send({ status: 'revoked', version: 1 });
		expect(revoke.status).toBe(200);
		expect(revoke.body.data.status).toBe('revoked');
	});

	it('mints real RS256 only with a configured authorizer, and revocation invalidates the bearer', async () => {
		const dataSource = Container.get(DataSource);
		if (dataSource.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(dataSource.options.type);
			return;
		}
		const [project, other] = await Promise.all([createTeamProject(), createTeamProject()]);
		const principal = { tenantId: project.id, actorId: 'actor' };
		const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
		const runner = dataSource.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, Container.get(DatabaseConfig).tablePrefix);
			const repo = new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
				db,
				'nrj8n_report_schedules_f23',
			);
			const service = new EmbeddedAnalyticsService({
				repo,
				ledger: new PostgresUsageLedgerRepository(db),
				keys: { ...pair, keyId: 'r37-test' },
				authorizeDataset: async (caller, datasetId) =>
					caller.tenantId === project.id && datasetId === input.datasetId,
			});
			await expect(
				service.create(principal, 'denied', { ...input, datasetId: 'unauthorized' }),
			).rejects.toMatchObject({ code: 'DATASET_FORBIDDEN' });
			const created = await service.create(principal, 'authorized', input);
			expect(created.record.status).toBe('active');
			const token = await service.issueEmbedToken(
				principal,
				created.record.id,
				input.allowedOrigins[0],
			);
			expect(
				(
					await service.verifyToken(
						token.token,
						principal,
						created.record.id,
						input.allowedOrigins[0],
					)
				).valid,
			).toBe(true);
			expect(
				(
					await service.verifyToken(
						token.token,
						{ ...principal, tenantId: other.id },
						created.record.id,
						input.allowedOrigins[0],
					)
				).valid,
			).toBe(false);
			const stored = await repo.findById(project.id, created.record.id);
			expect(JSON.stringify(stored?.payload)).not.toContain(token.token);
			expect(stored?.payload.slaCompliant).toBeNull();
			await expect(repo.deleteById(project.id, created.record.id)).rejects.toThrow(
				'Embed grant must be revoked before deletion',
			);
			const revoked = await service.update(principal, created.record.id, {
				version: created.record.version,
				status: 'revoked',
			});
			expect(revoked?.payload.tokenVersion).toBe(2);
			expect(
				(
					await service.verifyToken(
						token.token,
						principal,
						created.record.id,
						input.allowedOrigins[0],
					)
				).valid,
			).toBe(false);
		} finally {
			await runner.release();
		}
	});
});
