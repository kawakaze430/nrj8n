import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createNrj8nQueryExecutor, PostgresUsageLedgerRepository } from 'n8n-core';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});

beforeEach(async () => {
	await testDb.truncate(['User', 'Project']);
});

describe('NRJ8N foundation usage API', () => {
	test('denies anonymous users and a member of another project', async () => {
		const [member, stranger] = await Promise.all([createMember(), createMember()]);
		const project = await createTeamProject(undefined, member);
		const path = `/nrj8n/projects/${project.id}/usage`;

		const unauthenticated = await testServer.authlessAgent.get(path);
		expect(unauthenticated.status).toBe(401);
		const denied = await testServer.authAgentFor(stranger).get(path);
		expect(denied.status).toBe(403);
	});

	test('rejects a spoofed tenant header on the authorized project route', async () => {
		const owner = await createOwner();
		const project = await createTeamProject(undefined, owner);
		const response = await testServer
			.authAgentFor(owner)
			.get(`/nrj8n/projects/${project.id}/usage`)
			.set('x-tenant-id', 'spoofed-project');
		expect(response.status).toBe(403);
	});

	test('authorized host user reads only the requested project ledger, or explicit SQLite unavailable state', async () => {
		const owner = await createOwner();
		const [project, otherProject] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(),
		]);
		const dataSource = Container.get(DataSource);

		if (dataSource.options.type !== 'postgres') {
			const unavailable = await testServer.authAgentFor(owner).get(`/nrj8n/projects/${project.id}/usage`);
			expect(unavailable.status).toBe(503);
			return;
		}
		const runner = dataSource.createQueryRunner();
		try {
			await runner.connect();
			const ledger = new PostgresUsageLedgerRepository(
				createNrj8nQueryExecutor(runner, Container.get(DatabaseConfig).tablePrefix),
			);
			for (const [tenantId, entityId] of [
				[project.id, 'requested-project-entity'],
				[otherProject.id, 'other-project-entity'],
			]) {
				await ledger.append({
					tenantId, actorId: owner.id, featureId: 'foundation-api-test',
					entityId, action: 'create', latencyMs: 1,
				});
			}
		} finally {
			await runner.release();
		}
		const response = await testServer.authAgentFor(owner).get(`/nrj8n/projects/${project.id}/usage`);
		expect(response.status).toBe(200);
		expect(response.body.data.limit).toBe(50);
		expect(response.body.data.entries).toEqual([
			expect.objectContaining({ tenantId: project.id, entityId: 'requested-project-entity' }),
		]);
	});
});
