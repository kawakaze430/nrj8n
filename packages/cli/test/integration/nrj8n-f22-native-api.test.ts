import {
	createTeamProject,
	createWorkflow,
	linkUserToProject,
	testDb,
} from '@n8n/backend-test-utils';
import { DataSource, ProjectRelation, WorkflowEntity } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomBytes } from 'node:crypto';
import { vi } from 'vitest';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-crdt'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project', 'WorkflowEntity']));
afterEach(() => vi.unstubAllEnvs());

describe('F22 native mounted collaboration journal and policy-gated draft save', () => {
	it('binds durable concurrent edits to authenticated workflow and device, resolves conflict, saves actual draft, and revokes access', async () => {
		const owner = await createOwner(),
			member = await createMember(),
			outsider = await createMember();
		const project = await createTeamProject(undefined, owner),
			foreignProject = await createTeamProject(undefined, outsider);
		await linkUserToProject(member, project, 'project:admin');
		const workflow = await createWorkflow(
			{
				name: 'PRIVATE_WORKFLOW_NAME',
				nodes: [
					{
						id: 'layout-node',
						name: 'PRIVATE_NODE_NAME',
						type: 'n8n-nodes-base.noOp',
						typeVersion: 1,
						position: [0, 0],
						parameters: {},
					},
				],
			},
			project,
		);
		const foreign = await createWorkflow({ name: 'foreign-workflow' }, foreignProject);
		const path =
			'/api/v2/nrj8n/r11-crdt-multiplayer-co-editing-presence/' + project.id + '/' + workflow.id;
		const a = server.authAgentFor(owner, { noRest: true }),
			b = server.authAgentFor(member, { noRest: true }),
			stranger = server.authAgentFor(outsider, { noRest: true });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await a.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		vi.stubEnv('NRJ8N_F22_DEVICE_KEY', randomBytes(32).toString('hex'));
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect((await a.get(path)).status).toBe(503);
			return;
		}
		expect([403, 404]).toContain((await stranger.get(path)).status);
		expect([403, 404]).toContain(
			(
				await a.get(
					'/api/v2/nrj8n/r11-crdt-multiplayer-co-editing-presence/' + project.id + '/' + foreign.id,
				)
			).status,
		);
		const initial = await a.get(path);
		expect(initial.status).toBe(200);
		expect(initial.body.data.snapshot).toBeNull();
		expect(initial.body.data.baseline.nodes).toEqual([{ id: 'layout-node', position: [0, 0] }]);
		expect(JSON.stringify(initial.body)).not.toContain('PRIVATE_');
		const create = await a.post(path).set('Idempotency-Key', 'create').send({ schemaVersion: 1 });
		expect(create.status).toBe(201);
		const id = String(create.body.data.id),
			base = path + '/' + id;
		expect(
			(await a.post(path).set('Idempotency-Key', 'create').send({ schemaVersion: 1 })).body.data.id,
		).toBe(id);
		const ja = await a
			.post(base + '/join')
			.set('Idempotency-Key', 'tab-a')
			.send({ schemaVersion: 1 });
		const jb = await b
			.post(base + '/join')
			.set('Idempotency-Key', 'tab-b')
			.send({ schemaVersion: 1 });
		expect(ja.status).toBe(200);
		expect(jb.status).toBe(200);
		const ca = String(ja.body.data.clientId),
			cb = String(jb.body.data.clientId),
			ta = String(ja.body.data.deviceToken),
			tb = String(jb.body.data.deviceToken);
		expect(ca).not.toBe(cb);
		expect(ta).not.toBe(tb);
		const editA = {
			seq: 1,
			deps: {},
			nodeId: 'layout-node',
			field: 'position',
			kind: 'set',
			value: [10, 20],
		};
		const editB = { ...editA, value: [30, 40] };
		const send = async (agent: typeof a, token: string, key: string, operation: unknown) =>
			await agent
				.post(base + '/operations')
				.set('X-Nrj8n-Device', token)
				.set('Idempotency-Key', key)
				.send({ schemaVersion: 1, operation });
		expect((await send(b, ta, 'stolen', editB)).status).toBe(403);
		expect((await send(a, ta + 'x', 'tampered', editA)).status).toBe(403);
		expect(
			(
				await send(a, ta, 'forbidden-field', {
					...editA,
					field: 'parameters',
					value: { secret: 'NO' },
				})
			).status,
		).toBe(403);
		const results = await Promise.all([send(a, ta, 'a1', editA), send(b, tb, 'b1', editB)]);
		expect(results.map((r) => r.status)).toEqual([200, 200]);
		expect((await send(a, ta, 'a1', editA)).body.data.deduplicated).toBe(true);
		const read = await a.get(path);
		expect(read.status).toBe(200);
		const snapshot = read.body.data.snapshot;
		expect(snapshot.state.registers[0].values).toHaveLength(2);
		expect(snapshot.state.vector).toMatchObject({ [ca]: 1, [cb]: 1 });
		expect(read.body.data.baseline.nodes[0].position).toEqual([0, 0]);
		const operations = await a.get(base + '/operations').query({ after: '0', limit: '100' });
		expect(operations.status).toBe(200);
		expect(operations.body.data.operations).toHaveLength(2);
		for (const entry of operations.body.data.operations)
			expect(entry.digest).toMatch(/^[a-f0-9]{64}$/);
		const save = async (key: string, version: number, expectedChecksum: string) =>
			await a
				.post(base + '/save-draft')
				.set('X-Nrj8n-Device', ta)
				.set('Idempotency-Key', key)
				.send({ schemaVersion: 1, version, expectedChecksum });
		expect(
			(await save('conflict', snapshot.version, read.body.data.baseline.checksum)).status,
		).toBe(409);
		const resolution = { ...editA, seq: 2, deps: { [ca]: 1, [cb]: 1 }, value: [50, 60] };
		expect((await send(a, ta, 'resolve', resolution)).status).toBe(200);
		expect(
			(
				await b
					.post(base + '/heartbeat')
					.set('X-Nrj8n-Device', tb)
					.send({ schemaVersion: 1, cursor: { x: 30, y: 40, nodeId: 'layout-node' } })
			).status,
		).toBe(200);
		const resolved = await a.get(path);
		expect(resolved.body.data.snapshot.state.registers[0].values).toHaveLength(1);
		expect(resolved.body.data.presence.length).toBeGreaterThanOrEqual(2);
		const version = Number(resolved.body.data.snapshot.version),
			checksum = String(resolved.body.data.baseline.checksum);
		expect((await save('stale', version, 'incorrect-native-checksum')).status).toBe(409);
		const receipt = await save('native-save', version, checksum);
		expect(receipt.status).toBe(200);
		expect(receipt.body.data).toMatchObject({
			snapshotId: id,
			workflowId: workflow.id,
			positionsApplied: 1,
			version,
		});
		const native = await source.manager.findOneByOrFail(WorkflowEntity, { id: workflow.id });
		expect(native.nodes[0].position).toEqual([50, 60]);
		expect(native.nodes[0].name).toBe('PRIVATE_NODE_NAME');
		expect(native.activeVersionId).toBe(workflow.activeVersionId);
		expect(native.versionId).not.toBe(workflow.versionId);
		const replay = await save('native-save', version, checksum);
		expect(replay.status).toBe(200);
		expect(replay.body.data).toMatchObject({
			deduplicated: true,
			nativeVersionId: native.versionId,
		});
		const latest = await a.get(path);
		expect(latest.body.data.baseline.nodes[0].position).toEqual([50, 60]);
		expect(JSON.stringify(latest.body)).not.toContain('PRIVATE_');
		const archived = await a
			.patch(base)
			.set('Idempotency-Key', 'archive')
			.send({ schemaVersion: 1, change: { version, status: 'archived' } });
		expect(archived.status).toBe(200);
		const streamed = await a.get(base + '/stream');
		expect(streamed.status).toBe(200);
		expect(streamed.headers['content-type']).toContain('text/event-stream');
		expect(streamed.text).toContain('event: revision');
		expect(streamed.text).toContain('"status":"archived"');
		expect(streamed.text).not.toContain('PRIVATE_');
		await source.manager.delete(ProjectRelation, { projectId: project.id, userId: member.id });
		expect([403, 404]).toContain((await b.get(path)).status);
	}, 90000);
});
