import { createTeamProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	PostgresUsageLedgerRepository,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type SqlQueryExecutor,
} from 'n8n-core';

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
			const unavailable = await testServer
				.authAgentFor(owner)
				.get(`/nrj8n/projects/${project.id}/usage`);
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
					tenantId,
					actorId: owner.id,
					featureId: 'foundation-api-test',
					entityId,
					action: 'create',
					latencyMs: 1,
				});
			}
		} finally {
			await runner.release();
		}
		const response = await testServer
			.authAgentFor(owner)
			.get(`/nrj8n/projects/${project.id}/usage`);
		expect(response.status).toBe(200);
		expect(response.body.data.limit).toBe(50);
		expect(response.body.data.entries).toEqual([
			expect.objectContaining({ tenantId: project.id, entityId: 'requested-project-entity' }),
		]);
	});
});

describe('NRJ8N transactional mutation and outbox contract', () => {
	test('reserves once, rejects changed payload, rolls back audit/outbox, and protects worker lease on real PostgreSQL', async () => {
		const dataSource = Container.get(DataSource);
		const options = {
			databaseType: dataSource.options.type,
			createRunner: () => dataSource.createQueryRunner(),
			tablePrefix: Container.get(DatabaseConfig).tablePrefix,
		};
		if (options.databaseType !== 'postgres') {
			expect(() => new Nrj8nMutationCoordinator(options)).toThrow('require PostgreSQL');
			return;
		}
		const owner = await createOwner();
		const project = await createTeamProject(undefined, owner);
		const coordinator = new Nrj8nMutationCoordinator(options);
		const scope = {
			tenantId: project.id,
			actorId: owner.id,
			operation: 'integration.create',
			idempotencyKey: 'request-one',
			request: { quantity: 1 },
		};
		let executions = 0;
		const databaseWork = async (db: SqlQueryExecutor) => {
			executions += 1;
			const outboxId = await new PostgresNrj8nOutbox(db).enqueue({
				tenantId: project.id,
				eventKey: 'one-event',
				topic: 'integration.created',
				payload: { quantity: 1 },
			});
			await new PostgresUsageLedgerRepository(db).append({
				tenantId: project.id,
				actorId: owner.id,
				featureId: 'integration',
				entityId: outboxId,
				action: 'create',
				latencyMs: 1,
			});
			return { outboxId };
		};
		const results = await Promise.all(
			Array.from({ length: 5 }, async () => await coordinator.execute(scope, databaseWork)),
		);
		expect(executions).toBe(1);
		expect(results.filter((result) => !result.deduplicated)).toHaveLength(1);
		expect(new Set(results.map((result) => result.result.outboxId)).size).toBe(1);
		await expect(
			coordinator.execute({ ...scope, request: { quantity: 2 } }, databaseWork),
		).rejects.toMatchObject({
			code: 'IDEMPOTENCY_PAYLOAD_CONFLICT',
		});

		const failureScope = { ...scope, idempotencyKey: 'rolled-back' };
		await expect(
			coordinator.execute(failureScope, async (db) => {
				const outboxId = await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: project.id,
					eventKey: 'retry-event',
					topic: 'integration.retry',
					payload: { ok: true },
				});
				await new PostgresUsageLedgerRepository(db).append({
					tenantId: project.id,
					actorId: owner.id,
					featureId: 'integration',
					entityId: outboxId,
					action: 'create',
					latencyMs: 1,
				});
				throw new Error('injected mutation failure');
			}),
		).rejects.toThrow('injected mutation failure');

		const runner = dataSource.createQueryRunner();
		try {
			await runner.connect();
			const db = createNrj8nQueryExecutor(runner, options.tablePrefix);
			const ledger = new PostgresUsageLedgerRepository(db);
			expect(await ledger.listByTenant(project.id)).toHaveLength(1);
			const outbox = new PostgresNrj8nOutbox(db);
			const claims = await outbox.claim(project.id, 10, 60);
			expect(claims).toHaveLength(1);
			const [claimed] = claims;
			expect(claimed.eventKey).toBe('one-event');
			expect(await outbox.complete('wrong-tenant', claimed.id, claimed.leaseId)).toBe(false);
			expect(await outbox.complete(project.id, claimed.id, 'wrong-lease')).toBe(false);
			expect(await outbox.complete(project.id, claimed.id, claimed.leaseId)).toBe(true);
			expect(await outbox.claim(project.id)).toEqual([]);
		} finally {
			await runner.release();
		}

		const retried = await coordinator.execute(failureScope, async (db) => ({
			outboxId: await new PostgresNrj8nOutbox(db).enqueue({
				tenantId: project.id,
				eventKey: 'retry-event',
				topic: 'integration.retry',
				payload: { ok: true },
			}),
		}));
		expect(retried.deduplicated).toBe(false);
	});
});
