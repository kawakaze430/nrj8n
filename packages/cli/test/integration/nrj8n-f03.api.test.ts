import {
	createTeamProject,
	createWorkflow,
	linkUserToProject,
	testDb,
} from '@n8n/backend-test-utils';
import { DataSource, ProjectRelationRepository } from '@n8n/db';
import { Container } from '@n8n/di';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-hitl-approval'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});

const route = (projectId: string, workflowId: string) =>
	`/nrj8n/projects/${projectId}/workflows/${workflowId}/human-in-the-loop-approval-nodes`;

describe('F03 mounted human approval API', () => {
	beforeEach(async () => await testDb.truncate(['User', 'Project']));
	it('authenticates, enforces actual workflow/project ownership, active assignment and replay authorization', async () => {
		const [owner, reviewerA, reviewerB, unassigned, outsider] = await Promise.all([
			createOwner(),
			createMember(),
			createMember(),
			createMember(),
			createMember(),
		]);
		const [project, other] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		await Promise.all(
			[reviewerA, reviewerB, unassigned].map(
				async (member) => await linkUserToProject(member, project, 'project:admin'),
			),
		);
		const [workflow, foreign] = await Promise.all([
			createWorkflow({}, project),
			createWorkflow({}, other),
		]);
		const url = route(project.id, workflow.id);
		const ownerAgent = testServer.authAgentFor(owner);
		const input = {
			workflowId: workflow.id,
			nodeId: workflow.nodes[0].id,
			title: 'Gate',
			requiredQuorum: 2,
			approvers: [reviewerA.id, reviewerB.id],
			expiresInSeconds: 3600,
			metadata: { private: 'not visible in status responses' },
		};
		expect(
			(await testServer.authlessAgent.post(url).set('Idempotency-Key', 'create').send(input))
				.status,
		).toBe(401);
		expect(
			(
				await testServer
					.authAgentFor(outsider)
					.post(url)
					.set('Idempotency-Key', 'create')
					.send(input)
			).status,
		).toBe(403);
		expect(
			(
				await ownerAgent
					.post(url)
					.set('Idempotency-Key', 'create')
					.set('x-actor-id', reviewerA.id)
					.send(input)
			).status,
		).toBe(403);
		const db = Container.get(DataSource);
		if (db.options.type !== 'postgres') {
			expect((await ownerAgent.post(url).set('Idempotency-Key', 'create').send(input)).status).toBe(
				503,
			);
			return;
		}
		expect(
			(
				await ownerAgent
					.post(route(project.id, foreign.id))
					.set('Idempotency-Key', 'foreign')
					.send({ ...input, workflowId: foreign.id })
			).status,
		).toBe(404);
		expect(
			(
				await ownerAgent
					.post(url)
					.set('Idempotency-Key', 'wrong-node')
					.send({ ...input, nodeId: 'missing' })
			).status,
		).toBe(404);
		expect(
			(
				await ownerAgent
					.post(url)
					.set('Idempotency-Key', 'wrong-approver')
					.send({ ...input, approvers: [reviewerA.id, outsider.id] })
			).status,
		).toBe(403);
		const created = await ownerAgent.post(url).set('Idempotency-Key', 'create').send(input);
		expect(created.status).toBe(201);
		const id = String(created.body.data.approvalId);
		const detail = `${url}/${id}`;
		const replay = await ownerAgent.post(url).set('Idempotency-Key', 'create').send(input);
		expect(replay.status).toBe(200);
		expect(replay.body.data.approvalId).toBe(id);
		expect((await ownerAgent.get(`${route(other.id, foreign.id)}/${id}`)).status).toBe(404);
		expect((await testServer.authAgentFor(unassigned).get(detail)).status).toBe(404);
		const reviewerAgent = testServer.authAgentFor(reviewerA);
		const status = await reviewerAgent.get(detail);
		expect(status.status).toBe(200);
		expect(status.body.data).toMatchObject({
			status: 'pending',
			ownDecision: null,
			requiredQuorum: 2,
		});
		expect(status.body.data).not.toHaveProperty('metadata');
		expect(status.body.data).not.toHaveProperty('approvers');
		const vote = { version: 1, decision: 'approve', lamportClock: 0 };
		expect(
			(
				await reviewerAgent
					.post(`${detail}/decision`)
					.set('Idempotency-Key', 'spoof')
					.send({ ...vote, actorId: reviewerB.id })
			).status,
		).toBe(400);
		expect(
			(
				await ownerAgent
					.post(`${detail}/decision`)
					.set('Idempotency-Key', 'owner-not-assigned')
					.send(vote)
			).status,
		).toBe(404);
		const [first, second] = await Promise.all([
			reviewerAgent.post(`${detail}/decision`).set('Idempotency-Key', 'vote-a').send(vote),
			testServer
				.authAgentFor(reviewerB)
				.post(`${detail}/decision`)
				.set('Idempotency-Key', 'vote-b')
				.send(vote),
		]);
		expect(first.status).toBe(200);
		expect(second.status).toBe(200);
		expect([first.body.data.status, second.body.data.status].sort()).toEqual([
			'approved',
			'pending',
		]);
		const progress = await reviewerAgent.get(`${detail}/progress`).set('Last-Event-ID', '1');
		expect(progress.status).toBe(200);
		expect(progress.headers['content-type']).toContain('text/event-stream');
		expect(progress.text).toContain('"status":"approved"');
		expect(progress.text).not.toContain('not visible in status responses');
		await Container.get(ProjectRelationRepository).delete({
			projectId: project.id,
			userId: reviewerA.id,
		});
		expect((await reviewerAgent.get(detail)).status).toBe(403);
		expect(
			(await reviewerAgent.post(`${detail}/decision`).set('Idempotency-Key', 'vote-a').send(vote))
				.status,
		).toBe(403);
	});
});
