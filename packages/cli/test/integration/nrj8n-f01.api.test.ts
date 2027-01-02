import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	DurableDagWorkflowService,
	type DurableDagPayload,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresFeatureStateRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
} from 'n8n-core';
import { createHmac } from 'node:crypto';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-durable-dag'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});

const input = {
	workflowName: 'Durable workflow',
	nodes: [
		{ id: 'a', type: 'task', dependsOn: [], config: { secret: 'not-in-response' } },
		{ id: 'b', type: 'task', dependsOn: ['a'], config: {} },
	],
	initialContext: { count: 1 },
};

const route = (projectId: string) => `/nrj8n/projects/${projectId}/durable-dag-workflow-runtime`;

beforeEach(async () => await testDb.truncate(['User', 'Project']));

describe('NRJ8N F01 native durable DAG API', () => {
	it('denies anonymous requests, unrelated project members, and identity spoofing', async () => {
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
			.set('x-tenant-id', 'spoofed-project');
		expect(spoofed.status).toBe(403);
	});

	it('commits one execution, audit and outbox for concurrent authenticated requests', async () => {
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
		expect((await agent.post(route(project.id)).send(input)).status).toBe(400);
		const invalid = await agent
			.post(route(project.id))
			.set('Idempotency-Key', 'bad-graph')
			.send({ ...input, nodes: [{ id: 'a', type: 'task', dependsOn: ['a'], config: {} }] });
		expect(invalid.status).toBe(400);

		const responses = await Promise.all(
			Array.from(
				{ length: 5 },
				async () =>
					await testServer
						.authAgentFor(owner)
						.post(route(project.id))
						.set('Idempotency-Key', 'one')
						.send(input),
			),
		);
		expect(responses.filter((response) => response.status === 201)).toHaveLength(1);
		expect(responses.filter((response) => response.status === 200)).toHaveLength(4);
		const executionId = String(responses[0].body.data.executionId);
		expect(executionId).toMatch(/^[0-9a-f-]{36}$/);
		expect(new Set(responses.map((response) => response.body.data.executionId)).size).toBe(1);
		const conflict = await agent
			.post(route(project.id))
			.set('Idempotency-Key', 'one')
			.send({ ...input, initialContext: { count: 2 } });
		expect(conflict.status).toBe(409);

		const read = await agent.get(`${route(project.id)}/${executionId}`);
		expect(read.status).toBe(200);
		expect(read.body.data).toMatchObject({
			id: executionId,
			workflowName: input.workflowName,
			status: 'checkpointed',
			topologicalOrder: ['a', 'b'],
			completedNodes: [],
		});
		expect(JSON.stringify(read.body.data)).not.toContain('not-in-response');
		expect(read.body.data).not.toHaveProperty('encryptedDefinition');
		expect(read.body.data).not.toHaveProperty('encryptedCheckpoint');
		expect((await agent.get(`${route(other.id)}/${executionId}`)).status).toBe(404);
		const v2 = '/api/v2/nrj8n/durable-dag-workflow-runtime/' + project.id;
		const v2Agent = testServer.authAgentFor(owner, { noRest: true });
		const v2Replay = await v2Agent.post(v2).set('Idempotency-Key', 'one').send(input);
		expect(v2Replay.status).toBe(200);
		expect(v2Replay.body.data.executionId).toBe(executionId);
		expect((await v2Agent.get(v2 + '/' + executionId)).body.data).toEqual(read.body.data);
		expect((await testServer.restlessAgent.get(v2 + '/' + executionId + '/events')).status).toBe(
			401,
		);
		const stream = await v2Agent
			.get(v2 + '/' + executionId + '/events')
			.set('Accept', 'text/event-stream');
		expect(stream.status).toBe(200);
		expect(stream.text).toContain('event: dag-progress');
		expect(stream.text).toContain('"completedNodes":[]');
		expect(stream.text).not.toContain('not-in-response');
		const list = await agent.get(route(project.id));
		expect(list.body.data.entries).toHaveLength(1);

		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const encryptionKeyHex = createHmac('sha256', Container.get(InstanceSettings).encryptionKey)
			.update('nrj8n-durable-dag-v1')
			.digest('hex');
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const queryRunner = dataSource.createQueryRunner();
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
			const repo = new PostgresFeatureStateRepository<DurableDagPayload>(
				db,
				'nrj8n_core_f01_state_f01',
			);
			const ledger = new PostgresUsageLedgerRepository(db);
			expect(await ledger.listByTenant(project.id)).toHaveLength(1);
			const claims = await new PostgresNrj8nOutbox(db).claim(project.id);
			expect(claims).toHaveLength(1);
			expect(claims[0].topic).toBe('nrj8n.dag.dispatch');
			expect(claims[0].payload).toMatchObject({ executionId });
			const record = await repo.findById(project.id, executionId);
			if (!record) throw new Error('DAG state did not persist');
			const service = new DurableDagWorkflowService({ repo, ledger, encryptionKeyHex });
			expect(service.decryptDefinition(record)).toEqual(input.nodes);
			expect(service.decryptCheckpoint(record)).toEqual(input.initialContext);
			await expect(repo.deleteById(project.id, executionId)).rejects.toThrow(
				'Active DAG execution cannot be deleted',
			);

			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: dataSource.options.type,
				createRunner: () => dataSource.createQueryRunner(),
				tablePrefix: prefix,
			});
			await expect(
				coordinator.execute(
					{
						tenantId: project.id,
						actorId: owner.id,
						operation: 'nrj8n.f01.rollback-test',
						idempotencyKey: 'rollback',
						request: { test: true },
					},
					async (transaction) => {
						const txService = new DurableDagWorkflowService({
							repo: new PostgresFeatureStateRepository<DurableDagPayload>(
								transaction,
								'nrj8n_core_f01_state_f01',
							),
							ledger: new PostgresUsageLedgerRepository(transaction),
							encryptionKeyHex,
						});
						await txService.create({ tenantId: project.id, actorId: owner.id }, 'rollback', input);
						throw new Error('Injected F01 rollback');
					},
				),
			).rejects.toThrow('Injected F01 rollback');
			expect(await repo.findByIdempotencyKey(project.id, 'rollback')).toBeNull();
			expect(await ledger.listByTenant(project.id)).toHaveLength(1);
		}
	});
});
