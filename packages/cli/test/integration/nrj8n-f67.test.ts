import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import {
	createNrj8nQueryExecutor,
	DeterministicSchedulerService,
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	type SchedulerAuthority,
} from 'n8n-core';

describe('F67 real calendar scheduling reservation and retry', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('serializes competing tick workers and uses stable receipt-bound fire IDs', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			worker2 = { tenantId, actorId: 'worker2' };
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		let available = false;
		const ids: string[] = [];
		const authority: SchedulerAuthority = {
			authorize: async (principal, workflow) =>
				principal.tenantId === tenantId && workflow === 'workflow',
			readCalendar: async () => ({
				calendarId: 'NONE',
				revision: 'fixture-1',
				fromDate: '2000-01-01',
				throughDate: '2099-12-31',
				holidays: [],
				weekendDays: [0, 6],
			}),
			startWorkflow: async (request) => {
				ids.push(request.fireId);
				return available
					? { ...request, started: true, receiptId: 'receipt-' + request.fireId }
					: null;
			},
		};
		const service = new DeterministicSchedulerService(db, coordinator, authority);
		const now = Number(
			(
				await db.query<{ ms: string }>(
					'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
				)
			).rows[0]?.ms,
		);
		const startAtMs = Math.floor(now / 60000) * 60000 - 2 * 60000;
		const input = {
			scheduleName: 'fixture',
			workflowId: 'workflow',
			cronExpression: '* * * * *',
			timezone: 'UTC',
			holidayCalendar: 'NONE' as const,
			catchupPolicy: 'catchup_all' as const,
			startAtMs,
		};
		await expect(
			service.create({ ...p, tenantId: randomUUID() }, 'bad', input),
		).rejects.toMatchObject({ code: 'SCHEDULER_FORBIDDEN' });
		const created = await service.create(p, 'create', input);
		expect((await service.create(p, 'create', input)).id).toBe(created.id);
		await expect(
			service.create(p, 'create', { ...input, cronExpression: '1 * * * *' }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		const both = await Promise.all([
			service.tick(worker, created.id, 'tick-one'),
			service.tick(worker2, created.id, 'tick-two'),
		]);
		const reserved = both.flatMap((result) => result.result.fires);
		expect(reserved.length).toBeGreaterThanOrEqual(2);
		expect(new Set(reserved.map((f) => f.id)).size).toBe(reserved.length);
		expect(new Set(reserved.map((f) => f.localKey)).size).toBe(reserved.length);
		expect((await service.tick(worker, created.id, 'tick-one')).deduplicated).toBe(true);
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId,
			eventKey: 'unrelated',
			topic: 'unrelated',
			payload: { ok: true },
		});
		await expect(service.dispatch(worker)).rejects.toThrow();
		available = true;
		await sleep(5200);
		const enqueued = [];
		for (let i = 0; i < reserved.length; i++) enqueued.push(await service.dispatch(worker));
		expect(new Set(enqueued.map((f) => f?.fireId))).toEqual(new Set(reserved.map((f) => f.id)));
		expect(ids.filter((id) => id === ids[0])).toHaveLength(2);
		expect(await service.dispatch(worker)).toBeNull();
		expect(await new PostgresNrj8nOutbox(db).claim(tenantId, 1, 30, 'unrelated')).toHaveLength(1);
		const paused = await service.update(p, created.id, 'pause', {
			version: 1,
			scheduleStatus: 'paused',
		});
		expect(paused.version).toBe(2);
		await expect(
			service.update(p, created.id, 'stale', { version: 1, scheduleStatus: 'active' }),
		).rejects.toMatchObject({ code: 'SCHEDULER_VERSION_CONFLICT' });
		expect((await service.tick(worker, created.id, 'paused')).result.fires).toEqual([]);
		expect(await service.getById({ ...p, tenantId: randomUUID() }, created.id)).toBeNull();
	});
});
