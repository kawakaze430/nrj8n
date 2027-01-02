import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';
const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
const envKey = 'NRJ8N_PLATFORM_AUTHORITY',
	previous = process.env[envKey];
beforeEach(async () => {
	delete process.env[envKey];
	await testDb.truncate(['User', 'Project']);
});
afterEach(() => {
	if (previous === undefined) delete process.env[envKey];
	else process.env[envKey] = previous;
});
describe('F40 native project-scoped host boundary', () => {
	test('denies anonymous, cross-project and spoofed actors; independent native foundation remains responsive without P3', async () => {
		const [owner, other] = await Promise.all([createOwner(), createMember()]),
			project = await createTeamProject(undefined, owner),
			agent = server.authAgentFor(owner, { noRest: true });
		const base = '/api/v2/nrj8n/final-platform-integration-p3-kestrel-agentic-os/' + project.id,
			binding = '00000000-0000-4000-8000-000000000001';
		expect((await server.restlessAgent.get(base + '/' + binding)).status).toBe(401);
		expect(
			(await server.authAgentFor(other, { noRest: true }).get(base + '/' + binding)).status,
		).toBe(403);
		expect((await agent.get(base + '/' + binding).set('x-actor-id', 'attacker')).status).toBe(403);
		expect(
			(
				await agent
					.post(base)
					.send({
						action: 'bootstrap',
						idempotencyKey: 'fake',
						input: {
							profileRef: 'profile',
							traceparent: '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01',
							simulatedHopOverheadMs: 0,
						},
					})
			).status,
		).toBe(400);
		expect(
			(
				await agent
					.post(base)
					.send({
						action: 'bootstrap',
						idempotencyKey: 'no-token',
						input: {
							profileRef: 'profile',
							traceparent: '00-' + '1'.repeat(32) + '-' + '2'.repeat(16) + '-01',
						},
					})
			).status,
		).toBe(403);
		expect((await agent.get(base + '/' + binding)).status).toBe(503);
		const local = await server.authAgentFor(owner).get('/nrj8n/projects/' + project.id + '/usage');
		expect(local.status).toBe(Container.get(DataSource).options.type === 'postgres' ? 200 : 503);
	});
});
