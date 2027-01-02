import {
	createTeamProject,
	createWorkflow,
	linkUserToProject,
	testDb,
} from '@n8n/backend-test-utils';
import { DataSource, ExecutionEntity, ProjectRelation } from '@n8n/db';
import { Container } from '@n8n/di';
import { stringify } from 'flatted';
import { executeReplayPreview, REPLAY_PREVIEW_ABI } from 'n8n-core';
import { vi } from 'vitest';

import { Nrj8nReplayHost } from '@/services/nrj8n-replay-host';
import { createExecution } from './shared/db/executions';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-replay'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});

beforeEach(
	async () => await testDb.truncate(['ExecutionEntity', 'WorkflowEntity', 'User', 'Project']),
);
afterEach(() => vi.unstubAllEnvs());

describe('F08 native failed execution capture and actual isolated preview', () => {
	test('checks native source, protects tenant and creator, runs real worker and verifies immutable evidence', async () => {
		const owner = await createOwner();
		const [worker, intruder, outsider] = await Promise.all([
			createMember(),
			createMember(),
			createMember(),
		]);
		const project = await createTeamProject(undefined, owner);
		const foreign = await createTeamProject(undefined, outsider);
		await linkUserToProject(worker, project, 'project:admin');
		await linkUserToProject(intruder, project, 'project:admin');
		const [workflow, foreignWorkflow] = await Promise.all([
			createWorkflow({}, project),
			createWorkflow({}, foreign),
		]);
		const payload = {
			resultData: {
				runData: {},
				lastNodeExecuted: 'Start',
				error: { message: 'native-secret-fixture' },
			},
			executionData: {
				contextData: {},
				nodeExecutionStack: [],
				waitingExecution: {},
				waitingExecutionSource: {},
			},
			pushRef: 'editor-session-secret',
		};
		const source = Container.get(DataSource);
		const failure = await createExecution(
			{ finished: false, status: 'error', data: stringify(payload) },
			workflow,
		);
		const successful = await createExecution(
			{ finished: true, status: 'success', data: stringify(payload) },
			workflow,
		);
		const foreignFailure = await createExecution(
			{ finished: false, status: 'error', data: stringify(payload) },
			foreignWorkflow,
		);
		const actor = server.authAgentFor(owner, { noRest: true });
		const stranger = server.authAgentFor(intruder, { noRest: true });
		const root = '/api/v2/nrj8n/replay-dead-letter-debugger/';
		const path = root + project.id;
		const scope = { tenantId: project.id, actorId: owner.id };
		const work = { tenantId: project.id, actorId: worker.id };
		const capture = {
			schemaVersion: 1,
			workflowId: workflow.id,
			executionId: failure.id,
			sandboxCpuTimeoutMs: 5000,
		};
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'fake')).status).toBe(403);
		if (source.options.type !== 'postgres') {
			expect((await actor.post(path).set('Idempotency-Key', 'sqlite').send(capture)).status).toBe(
				503,
			);
			return;
		}
		vi.stubEnv('NRJ8N_F08_KEY_TEST_A', 'ab'.repeat(32));
		vi.stubEnv('NRJ8N_F08_KEY_TEST_B', 'cd'.repeat(32));
		vi.stubEnv(
			'NRJ8N_F08_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{ tenantId: project.id, workerActorId: worker.id, keyEnv: 'NRJ8N_F08_KEY_TEST_A' },
					{ tenantId: foreign.id, workerActorId: outsider.id, keyEnv: 'NRJ8N_F08_KEY_TEST_B' },
				],
			}),
		);
		const create = async (key: string, body: unknown = capture) =>
			await actor.post(path).set('Idempotency-Key', key).send(body);
		expect(
			(await create('forged', { ...capture, originalPayloadDigest: 'a'.repeat(64) })).status,
		).toBe(400);
		expect((await create('success', { ...capture, executionId: successful.id })).status).toBe(404);
		expect(
			(
				await create('foreign', {
					...capture,
					workflowId: foreignWorkflow.id,
					executionId: foreignFailure.id,
				})
			).status,
		).toBe(404);
		expect((await create('mismatch', { ...capture, executionId: foreignFailure.id })).status).toBe(
			404,
		);
		const created = await Promise.all([create('one'), create('one')]);
		expect(created.map((response) => response.status).sort()).toEqual([200, 201]);
		const id = String(created[0].body.data.jobId);
		expect(created[1].body.data.jobId).toBe(id);
		expect((await create('one', { ...capture, maxReplayAttempts: 5 })).status).toBe(409);
		expect((await stranger.get(path + '/' + id)).status).toBe(404);
		expect((await stranger.get(path)).body.data.items).toEqual([]);
		expect((await actor.get(root + foreign.id + '/' + id)).status).toBe(403);
		await linkUserToProject(owner, foreign, 'project:admin');
		expect((await actor.get(root + foreign.id + '/' + id)).status).toBe(404);
		const row = await actor.get(path + '/' + id);
		expect(row.body.data).toMatchObject({
			status: 'quarantined',
			replayAttempts: 0,
			liveReplayExecuted: false,
		});
		expect(JSON.stringify(row.body)).not.toContain('native-secret-fixture');
		expect(JSON.stringify(row.body)).not.toContain('editor-session-secret');
		const host = Container.get(Nrj8nReplayHost);
		const context = host.context(project.id);
		const loaded = await context.load(scope, workflow.id, failure.id);
		const operations = [
			{ op: 'set', path: ['resultData', 'previewMarker'], value: 'private-patch-marker' },
		];
		const change = {
			schemaVersion: 1,
			change: { version: 1, action: 'preview', abi: REPLAY_PREVIEW_ABI, operations },
		};
		expect(
			(
				await actor
					.patch(path + '/' + id)
					.set('Idempotency-Key', 'invalid')
					.send({
						...change,
						change: {
							...change.change,
							operations: [{ op: 'set', path: ['__proto__', 'x'], value: true }],
						},
					})
			).status,
		).toBe(400);
		expect(
			(
				await actor
					.patch(path + '/' + id)
					.set('Idempotency-Key', 'preview')
					.send(change)
			).status,
		).toBe(202);
		expect(
			(
				await actor
					.patch(path + '/' + id)
					.set('Idempotency-Key', 'preview')
					.send(change)
			).status,
		).toBe(200);
		expect(JSON.stringify(await context.repo.findById(project.id, id))).not.toContain(
			'private-patch-marker',
		);
		expect(
			await host.dispatchConfigured({ tenantId: project.id, actorId: intruder.id }),
		).toBeNull();
		const done = await host.dispatchConfigured(work);
		expect(done?.result).toMatchObject({ jobId: id, state: 'previewed', replayAttempts: 1 });
		const result = await actor.get(path + '/' + id);
		expect(result.body.data).toMatchObject({
			status: 'previewed',
			replayAttempts: 1,
			liveReplayExecuted: false,
			previewResult: executeReplayPreview(loaded.data, operations),
		});
		expect(JSON.stringify(result.body)).not.toContain('private-patch-marker');
		expect((await actor.get(path + '/' + id + '/progress')).text).toContain('previewed');
		expect(await host.dispatchConfigured(work)).toBeNull();
		expect((await source.manager.findOneBy(ExecutionEntity, { id: failure.id }))?.status).toBe(
			'error',
		);
		// A real membership revocation invalidates the configured worker, not just its cached token.
		await source.manager.delete(ProjectRelation, { projectId: project.id, userId: worker.id });
		expect(await host.dispatchConfigured(work)).toBeNull();
	}, 90000);
});
