import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	QueueModeAutoscalingService,
	type QueueScaleAdapter,
	type QueueScaleAuthorizer,
	type QueueTelemetryProvider,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F06 migrated policies and receipt-bound autoscaling', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('isolates tenants, reserves one operation, recovers provider receipts and never fabricates scaling', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(source.options.type).toBe('sqlite');
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' };
		const authorize: QueueScaleAuthorizer = async (p, queue, action) =>
			Promise.resolve(
				p.tenantId === tenantId &&
					queue === 'work' &&
					(p.actorId === 'owner'
						? action !== 'dispatch'
						: p.actorId === 'worker' && action === 'dispatch'),
			);
		let available = true,
			readyWorkers = 2,
			queueDepth = 250,
			cap = 20;
		const observe: QueueTelemetryProvider = async () => {
			if (!available) return Promise.reject(new Error('telemetry offline'));
			return Promise.resolve({
				maxAuthorizedWorkers: cap,
				telemetry: {
					observedAtMs: Date.now(),
					queueDepth,
					inFlightJobs: 0,
					readyWorkers,
					busyWorkers: Math.min(2, readyWorkers),
					observedQueryMemoryMb: 300,
				},
			});
		};
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const queryRunner = source.createQueryRunner();
					try {
						return await queryRunner.query(sql, params, useStructuredResult);
					} finally {
						await queryRunner.release();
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
		const service = new QueueModeAutoscalingService(db, coordinator, authorize, observe);
		await expect(
			service.create({ tenantId, actorId: 'intruder' }, 'bad', { queueName: 'work' }),
		).rejects.toMatchObject({ code: 'QUEUE_ACCESS_DENIED' });
		const results = await Promise.all(
			Array.from(
				{ length: 3 },
				async () => await service.create(owner, 'create', { queueName: 'work' }),
			),
		);
		expect(results.filter((r) => !r.deduplicated)).toHaveLength(1);
		const id = results[0].result.id;
		expect(new Set(results.map((r) => r.result.id)).size).toBe(1);
		await expect(
			service.create(owner, 'create', { queueName: 'work', maxWorkers: 30 }),
		).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
		await expect(service.create(owner, 'second', { queueName: 'work' })).rejects.toMatchObject({
			code: 'QUEUE_POLICY_EXISTS',
		});
		expect(await service.getById({ tenantId: randomUUID(), actorId: 'owner' }, id)).toBeNull();
		available = false;
		const degraded = await service.reconcile(owner, id, 'offline', 1);
		expect(degraded?.result).toMatchObject({
			reason: 'provider_unavailable',
			intentId: null,
			version: 2,
		});
		expect((await service.getById(owner, id))?.status).toBe('degraded');
		available = true;
		const plan = await service.reconcile(owner, id, 'sample', 2);
		const intentId = plan?.result.intentId;
		if (!intentId) throw new Error('Missing scale intent');
		expect(plan?.result).toMatchObject({ reason: 'scale_up', version: 3 });
		const again = await service.reconcile(owner, id, 'sample', 2);
		expect(again?.deduplicated).toBe(true);
		const repeat = await service.reconcile(owner, id, 'again', 3);
		expect(repeat?.result).toMatchObject({ reason: 'pending_receipt', intentId });
		await expect(
			service.update(owner, id, 'pause', { version: 3, paused: true }),
		).rejects.toMatchObject({ code: 'SCALE_PENDING' });
		const receipts = new Map<string, Awaited<ReturnType<QueueScaleAdapter['apply']>>>();
		let calls = 0;
		const adapter: QueueScaleAdapter = {
			lookup: async (request) => Promise.resolve(receipts.get(request.operationId) ?? null),
			apply: async (request) => {
				calls += 1;
				expect(request.tenantId).toBe(tenantId);
				expect(request.expectedWorkers).toBe(2);
				expect(request.desiredWorkers).toBe(7);
				readyWorkers = request.desiredWorkers;
				const receipt = {
					operationId: request.operationId,
					tenantId,
					queueName: request.queueName,
					desiredWorkers: readyWorkers,
					receiptId: 'real-fixture-receipt',
					applied: true as const,
				};
				receipts.set(request.operationId, receipt);
				// Simulate ambiguous provider response after actual fixture state changed.
				return Promise.reject(new Error('lost response'));
			},
		};
		await expect(service.dispatch(owner, intentId, adapter)).rejects.toMatchObject({
			code: 'QUEUE_ACCESS_DENIED',
		});
		await expect(service.dispatch(worker, intentId, adapter)).rejects.toThrow('lost response');
		expect(calls).toBe(1);
		expect(await service.dispatch(worker, intentId, adapter)).toBeNull();
		// Expire the lease as a deterministic crash recovery fixture, not a live timer.
		const table = '"' + (prefix + 'nrj8n_scale_intents_f06').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${table} SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND id=$2`,
			[tenantId, intentId],
		);
		expect(await service.dispatch(worker, intentId, adapter)).toMatchObject({
			status: 'applied',
		});
		expect(calls).toBe(1);
		expect(await service.dispatch(worker, intentId, adapter)).toBeNull();
		expect((await service.getById(owner, id))?.payload_json.lastScaleAtMs).toEqual(
			expect.any(Number),
		);
		// A changed cap before any dispatch supersedes the old intent without external calls.
		queueDepth = 500;
		const next = await service.reconcile(owner, id, 'next', 4);
		const nextId = next?.result.intentId;
		if (!nextId) throw new Error('Missing second intent');
		cap = 7;
		expect(await service.dispatch(worker, nextId, adapter)).toMatchObject({
			status: 'superseded',
		});
		expect(calls).toBe(1);
		const paused = await service.update(owner, id, 'pause', { version: 5, paused: true });
		expect(paused?.result.status).toBe('paused');
		expect((await service.reconcile(owner, id, 'paused', 6))?.result.reason).toBe('paused');
		expect(
			await db.query(`SELECT id FROM ${table} WHERE tenant_id=$1 AND status='applied'`, [
				tenantId,
			]),
		).toMatchObject({ rowCount: 1 });
		await expect(
			db.query(`DELETE FROM ${table} WHERE tenant_id=$1 AND id=$2`, [tenantId, intentId]),
		).rejects.toThrow('Scaling history is immutable');
	});
});
