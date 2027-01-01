import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	AgentHandoffService,
	type AgentHandoffPayload,
	createAgentHandoffTransaction,
	createNrj8nQueryExecutor,
	decideAgentHandoffTransaction,
	Nrj8nMutationCoordinator,
	PostgresBatch11FeatureRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
} from 'n8n-core';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-agent-handoff'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));

const input = {
	agentSessionId: 'f51-agent',
	microVmId: 'f51-microvm',
	sourceSystem: 'r38_open_jarvis' as const,
	checkpointStateJson: '{"step":2,"secret":"not-in-read-response"}',
	expectedWaitMinutes: 10080,
	multiStageApproval: false,
	approvalChannel: 'web' as const,
	callbackUrl: 'https://r38.example.test/callback',
};
const route = (projectId: string) => `/nrj8n/projects/${projectId}/agent-checkpoint-handoffs`;

describe('F51 native handoff API', () => {
	it('enforces authenticated project scope and denies spoofed identity headers', async () => {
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

	it('commits one handoff and one resume intent without persisting a raw signature', async () => {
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
				.set('Idempotency-Key', 'create')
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
						.set('Idempotency-Key', 'create')
						.send(input),
			),
		);
		expect(responses.filter((response) => response.status === 201)).toHaveLength(1);
		expect(responses.filter((response) => response.status === 200)).toHaveLength(3);
		const id = String(responses[0].body.data.id);
		const token = String(responses[0].body.data.callbackTokenSignature);
		expect(token).toMatch(/^[a-f0-9]{64}$/);
		expect(new Set(responses.map((response) => response.body.data.id)).size).toBe(1);
		expect(
			new Set(responses.map((response) => response.body.data.callbackTokenSignature)).size,
		).toBe(1);
		const read = await agent.get(`${route(project.id)}/${id}`);
		expect(read.status).toBe(200);
		expect(read.body.data).not.toHaveProperty('callbackTokenSignature');
		expect(read.body.data).not.toHaveProperty('encryptedCheckpoint');
		expect(read.body.data.idleVmMinutesBurned).toBeNull();
		expect((await agent.get(`${route(other.id)}/${id}`)).status).toBe(404);
		expect(JSON.stringify(read.body.data)).not.toContain('not-in-read-response');

		const decision = {
			version: 1,
			resumeAction: 'approve_and_resume',
			callbackTokenSignature: token,
		};
		const invalid = await agent
			.post(`${route(project.id)}/${id}/decision`)
			.set('Idempotency-Key', 'bad-decision')
			.send({ ...decision, callbackTokenSignature: '0'.repeat(64) });
		expect(invalid.status).toBe(403);
		const approved = await agent
			.post(`${route(project.id)}/${id}/decision`)
			.set('Idempotency-Key', 'approve')
			.send(decision);
		expect(approved.status).toBe(200);
		expect(approved.body.data.status).toBe('resume_requested');
		const replay = await agent
			.post(`${route(project.id)}/${id}/decision`)
			.set('Idempotency-Key', 'approve')
			.send(decision);
		expect(replay.body.data.deduplicated).toBe(true);
		const latest = await agent.get(`${route(project.id)}/${id}`);
		expect(latest.body.data.resumedAt).toBeNull();
		expect(latest.body.data.idleVmMinutesBurned).toBeNull();

		const runner = dataSource.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, Container.get(DatabaseConfig).tablePrefix);
			const repo = new PostgresBatch11FeatureRepository<AgentHandoffPayload>(
				db,
				'nrj8n_agent_checkpoint_handoffs_f51',
			);
			const stored = await repo.findById(project.id, id);
			expect(stored?.payload.status).toBe('resume_requested');
			expect(JSON.stringify(stored?.payload)).not.toContain(token);
			expect(JSON.stringify(stored?.payload)).not.toContain('not-in-read-response');
			expect(await new PostgresUsageLedgerRepository(db).listByTenant(project.id)).toHaveLength(2);
			const events = await new PostgresNrj8nOutbox(db).claim(project.id);
			expect(events.map((event) => event.topic).sort()).toEqual([
				'nrj8n.agent-handoff.approval',
				'nrj8n.agent-handoff.resume',
			]);
			await expect(repo.deleteById(project.id, id)).rejects.toThrow(
				'Pending agent handoff cannot be deleted',
			);
		} finally {
			await runner.release();
		}
	});

	it('simulates a seven-day approval wait with two distinct reviewers in PostgreSQL', async () => {
		const dataSource = Container.get(DataSource);
		if (dataSource.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(dataSource.options.type);
			return;
		}
		const project = await createTeamProject();
		const creator = { tenantId: project.id, actorId: 'creator' };
		const first = { tenantId: project.id, actorId: 'reviewer-a' };
		const second = { tenantId: project.id, actorId: 'reviewer-b' };
		let now = Date.UTC(2027, 0, 1);
		const keys = {
			signingSecret: 'independent-signing-material-for-pg-test',
			encryptionKey: Buffer.alloc(32, 33),
			clock: () => now,
		};
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: dataSource.options.type,
			createRunner: () => dataSource.createQueryRunner(),
			tablePrefix: prefix,
		});
		const created = await createAgentHandoffTransaction(
			coordinator,
			creator,
			'wait',
			{ ...input, multiStageApproval: true },
			keys,
		);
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
			const repo = new PostgresBatch11FeatureRepository<AgentHandoffPayload>(
				db,
				'nrj8n_agent_checkpoint_handoffs_f51',
			);
			const row = await repo.findById(project.id, created.result.handoffId);
			if (!row) throw new Error('Handoff missing');
			const service = new AgentHandoffService(
				repo,
				new PostgresUsageLedgerRepository(db),
				keys.signingSecret,
				keys.encryptionKey,
				keys.clock,
			);
			expect(JSON.parse(service.decryptCheckpoint(row))).toEqual(
				JSON.parse(input.checkpointStateJson),
			);
			const token = service.issueCallbackToken(creator, row);
			if (!token) throw new Error('Expected callback token');
			now += 7 * 24 * 60 * 60 * 1000;
			const stage = await decideAgentHandoffTransaction(
				coordinator,
				first,
				'stage-1',
				row.id,
				{
					version: 1,
					resumeAction: 'approve_and_resume',
					callbackTokenSignature: token,
				},
				keys,
			);
			expect(stage.result.status).toBe('suspended');
			await expect(
				decideAgentHandoffTransaction(
					coordinator,
					first,
					'repeat',
					row.id,
					{
						version: 2,
						resumeAction: 'approve_and_resume',
						callbackTokenSignature: token,
					},
					keys,
				),
			).rejects.toMatchObject({ code: 'HANDOFF_DUPLICATE_APPROVER' });
			const final = await decideAgentHandoffTransaction(
				coordinator,
				second,
				'stage-2',
				row.id,
				{
					version: 2,
					resumeAction: 'approve_and_resume',
					callbackTokenSignature: token,
				},
				keys,
			);
			expect(final.result.status).toBe('resume_requested');
			expect(final.result.approvals).toBe(2);
			const stored = await repo.findById(project.id, row.id);
			expect(stored?.payload.idleVmMinutesBurned).toBeNull();
			expect(stored?.payload.resumedAt).toBeNull();
			expect(await new PostgresUsageLedgerRepository(db).listByTenant(project.id)).toHaveLength(3);
		}
	});
});
