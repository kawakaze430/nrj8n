import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { ErrorReporter } from 'n8n-core';
import { vi } from 'vitest';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-foundation'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => vi.restoreAllMocks());
describe('F38 actual authenticated workspace bootstrap and preferences', () => {
	test('isolates projects and users, rejects fake metrics, persists compare-and-swap preferences and real degraded mode', async () => {
		const [owner, member, stranger] = await Promise.all([
				createOwner(),
				createMember(),
				createMember(),
			]),
			project = await createTeamProject(undefined, member),
			otherProject = await createTeamProject(undefined, stranger);
		const base = '/api/v2/session/bootstrap?projectId=',
			path = base + project.id,
			agent = server.authAgentFor(member, { noRest: true }),
			admin = server.authAgentFor(owner, { noRest: true }),
			external = server.authAgentFor(stranger, { noRest: true });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await external.get(path)).status).toBe(403);
		expect(
			(await agent.get(path).set('x-user-id', 'spoof').set('x-actor-id', 'spoof')).status,
		).toBe(403);
		expect((await agent.get('/api/v2/session/bootstrap')).status).toBe(400);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await agent.get(path)).status).toBe(503);
			return;
		}
		const initial = await agent.get(path);
		expect(initial.status).toBe(200);
		expect(initial.body.data).toMatchObject({
			projectId: project.id,
			version: 0,
			standaloneMode: true,
			preferences: { activeRoute: '/workflows', completedSteps: [] },
			features: { siblingFlags: 'unconfigured' },
		});
		expect(initial.body.data).not.toHaveProperty('coreWebVitalsSlaMet');
		const prefs = {
			activeRoute: '/credentials',
			completedSteps: ['choose-workspace', 'open-credentials'],
		};
		expect(
			(
				await agent.patch(path).send({
					idempotencyKey: 'fake',
					input: { version: 0, preferences: prefs, lcpMs: 1, wcagCriticalViolations: 0 },
				})
			).status,
		).toBe(400);
		const request = { idempotencyKey: 'prefs', input: { version: 0, preferences: prefs } };
		const reported = vi.spyOn(Container.get(ErrorReporter), 'error');
		const saved = await agent.patch(path).send(request);
		expect(
			saved.status,
			JSON.stringify({
				body: saved.body,
				errors: reported.mock.calls.map(([error]) =>
					error instanceof Error ? error.stack : String(error),
				),
			}),
		).toBe(200);
		expect(saved.body.data.result).toEqual({ version: 1, preferences: prefs });
		expect((await agent.patch(path).send(request)).body.data.deduplicated).toBe(true);
		expect(
			(
				await agent
					.patch(path)
					.send({ idempotencyKey: 'concurrent', input: { version: 0, preferences: prefs } })
			).status,
		).toBe(409);
		expect((await agent.get(path)).body.data.preferences).toEqual(prefs);
		expect((await admin.get(path)).body.data.version).toBe(0);
		expect((await external.get(base + otherProject.id)).body.data.version).toBe(0);
		expect((await agent.get(base + otherProject.id)).status).toBe(403);
		const changed = {
			activeRoute: '/executions',
			completedSteps: ['choose-workspace', 'open-credentials', 'open-executions'],
		};
		expect(
			(
				await agent
					.patch(path)
					.send({ idempotencyKey: 'next', input: { version: 1, preferences: changed } })
			).body.data.result,
		).toEqual({ version: 2, preferences: changed });
		expect((await agent.get(path)).body.data.version).toBe(2);
	});
});
