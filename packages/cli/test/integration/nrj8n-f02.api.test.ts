import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	claimCloudEventsDeliveryBatch,
	CloudEventsBusService,
	type CloudEventsBusPayload,
	createNrj8nQueryExecutor,
	dispatchCloudEventsBatch,
	InstanceSettings,
	Nrj8nMutationCoordinator,
	PostgresFeatureStateRepository,
	PostgresNrj8nOutbox,
	PostgresUsageLedgerRepository,
	recordCloudEventDelivery,
} from 'n8n-core';
import { createHmac } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const testServer = setupTestServer({
	endpointGroups: ['nrj8n-cloudevents-bus'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));

const input = {
	eventType: 'workflow.completed',
	source: '/workflow',
	subject: 'workflow-1',
	targetChannel: 'internal-bus',
	maxDeliveryAttempts: 2,
	data: { count: 1 },
};
const route = (projectId: string) => `/nrj8n/projects/${projectId}/cloudevents-cross-platform-bus`;

describe('F02 native transactional CloudEvents bus', () => {
	it('enforces project authorization and rejects spoofed tenant headers', async () => {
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

	it('commits one signed event and outbox, retries through a real lease and streams actual delivery', async () => {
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
		const jobId = String(responses[0].body.data.jobId);
		expect(new Set(responses.map((response) => response.body.data.jobId)).size).toBe(1);
		const conflict = await agent
			.post(route(project.id))
			.set('Idempotency-Key', 'one')
			.send({ ...input, data: { count: 2 } });
		expect(conflict.status).toBe(409);
		const queued = await agent.get(`${route(project.id)}/${jobId}`);
		expect(queued.body.data).toMatchObject({ status: 'queued', deliveryAttempts: 0 });
		expect(queued.body.data).not.toHaveProperty('hmacSignatureHex');
		expect((await agent.get(`${route(other.id)}/${jobId}`)).status).toBe(404);

		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const secret = createHmac('sha256', Container.get(InstanceSettings).encryptionKey)
			.update('nrj8n-cloudevents-signing-v1')
			.digest('hex');
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: dataSource.options.type,
			createRunner: () => dataSource.createQueryRunner(),
			tablePrefix: prefix,
		});
		const worker = { tenantId: project.id, actorId: 'f02-worker' };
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
		const repo = new PostgresFeatureStateRepository<CloudEventsBusPayload>(
			db,
			'nrj8n_core_f02_state_f02',
		);
		const ledger = new PostgresUsageLedgerRepository(db);
		const bus = new CloudEventsBusService({ repo, ledger, signingSecret: secret });
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: project.id,
			eventKey: 'other-intent',
			topic: 'unrelated-topic',
			payload: { unrelated: true },
		});
		const claims = await claimCloudEventsDeliveryBatch(db, project.id, 10, 30);
		expect(claims).toHaveLength(1);
		expect(claims[0].payload).toMatchObject({ jobId });
		const lease = { outboxId: claims[0].id, leaseId: claims[0].leaseId, jobId };
		await expect(
			recordCloudEventDelivery(coordinator, { ...worker, tenantId: other.id }, lease, 'delivered'),
		).rejects.toMatchObject({ code: 'DELIVERY_LEASE_LOST' });
		await expect(
			recordCloudEventDelivery(coordinator, worker, { ...lease, jobId: 'other-job' }, 'delivered'),
		).rejects.toMatchObject({ code: 'DELIVERY_LEASE_LOST' });
		const retry = await recordCloudEventDelivery(coordinator, worker, lease, 'retry', 1);
		expect(retry.result).toMatchObject({ status: 'retrying', deliveryAttempts: 1 });
		const replay = await recordCloudEventDelivery(coordinator, worker, lease, 'retry', 1);
		expect(replay.deduplicated).toBe(true);
		await sleep(1100);
		let delivered = 0;
		const result = await dispatchCloudEventsBatch(
			db,
			coordinator,
			worker,
			secret,
			async (envelope, signature, context) => {
				expect(context.jobId).toBe(jobId);
				expect(context.attempt).toBe(2);
				expect(bus.verifyEnvelopeSignature(envelope, signature)).toBe(true);
				delivered += 1;
				return Promise.resolve();
			},
		);
		expect(delivered).toBe(1);
		expect(result[0].result).toMatchObject({ status: 'delivered', deliveryAttempts: 2 });
		expect(await ledger.listByTenant(project.id)).toHaveLength(3);
		const unrelated = await new PostgresNrj8nOutbox(db).claim(
			project.id,
			10,
			30,
			'unrelated-topic',
		);
		expect(unrelated).toHaveLength(1);

		const progress = await agent.get(`${route(project.id)}/${jobId}/progress`);
		expect(progress.status).toBe(200);
		expect(progress.headers['content-type']).toContain('text/event-stream');
		expect(progress.text).toContain('event: progress');
		expect(progress.text).toContain('"status":"delivered"');
	});
});
