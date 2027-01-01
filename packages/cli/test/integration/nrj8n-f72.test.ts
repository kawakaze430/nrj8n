import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	FairShareQueueService,
	Nrj8nMutationCoordinator,
	type FairShareAuthorizer,
	type FairJobProvider,
	type FairWorkerProvider,
	type FairStartGate,
	type FairReceiptProvider,
	type PoolPolicy,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F72 real PostgreSQL weighted shared queues and dedicated lanes', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('enforces tenant backpressure and weighted claims while interactive/dedicated pools stay separate', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const a = { tenantId: randomUUID(), actorId: 'owner-a' },
			b = { tenantId: randomUUID(), actorId: 'owner-b' };
		const platform = { tenantId: randomUUID(), actorId: 'scheduler' },
			wrong = { ...platform, actorId: 'intruder' };
		const suffix = randomUUID().slice(0, 8);
		const batch: PoolPolicy = {
			poolId: 'batch-' + suffix,
			lane: 'batch',
			dedicatedTenantId: null,
			revision: 1,
			maxQueued: 100,
			maxInFlight: 20,
			maxTenants: 10,
			quantumUnits: 1,
		};
		const interactive: PoolPolicy = {
			...batch,
			poolId: 'interactive-' + suffix,
			lane: 'interactive',
			maxInFlight: 5,
		};
		const dedicated: PoolPolicy = {
			...batch,
			poolId: 'dedicated-' + suffix,
			lane: 'interactive',
			dedicatedTenantId: a.tenantId,
			maxTenants: 1,
			maxInFlight: 2,
		};
		const allPools = [batch, interactive, dedicated];
		const authorize: FairShareAuthorizer = async (p) =>
			p.tenantId === a.tenantId || p.tenantId === b.tenantId;
		const jobProvider: FairJobProvider = async (p, jobId, executionId, requestedLane) => {
			const pool =
				requestedLane === 'batch' ? batch : jobId.startsWith('dedicated') ? dedicated : interactive;
			return {
				tenantId: p.tenantId,
				jobId,
				executionId,
				workRef: 'ref-' + jobId,
				costUnits: 1,
				pool,
				tenant: {
					tenantId: p.tenantId,
					revision: 1,
					weight: p.tenantId === a.tenantId ? 3 : 1,
					maxQueued: 40,
					maxInFlight: pool.maxInFlight,
				},
			};
		};
		const workerProvider: FairWorkerProvider = async (p, poolId) => {
			const pool = allPools.find((x) => x.poolId === poolId);
			return p.actorId === platform.actorId && p.tenantId === platform.tenantId && pool
				? {
						workerId: 'worker-' + poolId,
						poolId,
						lane: pool.lane,
						dedicatedTenantId: pool.dedicatedTenantId,
						policyRevision: pool.revision,
					}
				: null;
		};
		let gateAvailable = true;
		const gate: FairStartGate = async (_p, job) =>
			gateAvailable
				? {
						tenantId: job.tenantId,
						jobId: job.jobId,
						executionId: job.executionId,
						poolId: job.poolId,
						leaseId: job.leaseId,
						approved: true,
						permitDigest: 'a'.repeat(64),
						expiresAtMs: Date.now() + 10000,
					}
				: null;
		const receipts = new Map<string, NonNullable<Awaited<ReturnType<FairReceiptProvider>>>>();
		let changedReceipt = false;
		const receipt: FairReceiptProvider = async (_p, job, receiptId) => {
			const previous = receipts.get(receiptId);
			if (previous) return changedReceipt ? { ...previous, outcome: 'failed' as const } : previous;
			const created = {
				tenantId: job.tenantId,
				jobId: job.jobId,
				executionId: job.executionId,
				poolId: job.poolId,
				leaseId: job.leaseId,
				receiptId,
				outcome: 'completed' as const,
				finishedAtMs: Date.now(),
			};
			receipts.set(receiptId, created);
			return created;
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
		{
			const coordinator = new Nrj8nMutationCoordinator({
				databaseType: source.options.type,
				createRunner: () => source.createQueryRunner(),
				tablePrefix: prefix,
			});
			const service = new FairShareQueueService(
				db,
				coordinator,
				authorize,
				jobProvider,
				workerProvider,
				gate,
				receipt,
			);
			const bulk = await Promise.all(
				Array.from(
					{ length: 40 },
					async (_, i) =>
						await service.create(a, 'a-' + i, {
							jobId: 'batch-a-' + i,
							executionId: 'exec-a-' + i,
							requestedLane: 'batch',
						}),
				),
			);
			await Promise.all(
				Array.from(
					{ length: 12 },
					async (_, i) =>
						await service.create(b, 'b-' + i, {
							jobId: 'batch-b-' + i,
							executionId: 'exec-b-' + i,
							requestedLane: 'batch',
						}),
				),
			);
			await expect(
				service.create(a, 'over', { jobId: 'over', executionId: 'over', requestedLane: 'batch' }),
			).rejects.toMatchObject({ code: 'FAIR_QUEUE_BACKPRESSURE' });
			expect(
				(
					await service.create(a, 'a-0', {
						jobId: 'batch-a-0',
						executionId: 'exec-a-0',
						requestedLane: 'batch',
					})
				).deduplicated,
			).toBe(true);
			await expect(
				service.create(a, 'a-0', {
					jobId: 'changed',
					executionId: 'changed',
					requestedLane: 'batch',
				}),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			expect(await service.getById(b, bulk[0].result.id)).toBeNull();
			const interactiveJob = await service.create(b, 'interactive', {
				jobId: 'interactive-b',
				executionId: 'interactive-exec',
				requestedLane: 'interactive',
			});
			await service.create(a, 'dedicated', {
				jobId: 'dedicated-a',
				executionId: 'dedicated-exec',
				requestedLane: 'interactive',
			});
			await expect(
				service.create(b, 'dedicated', {
					jobId: 'dedicated-b',
					executionId: 'wrong',
					requestedLane: 'interactive',
				}),
			).rejects.toThrow('Invalid pool or tenant entitlement');
			await expect(service.claim(wrong, batch.poolId, 'bad')).rejects.toMatchObject({
				code: 'FAIR_WORKER_DENIED',
			});
			const claimed = await Promise.all(
				Array.from(
					{ length: 20 },
					async (_, i) => await service.claim(platform, batch.poolId, 'batch-claim-' + i),
				),
			);
			const leased = claimed.map((r) => r.result.job).filter((job) => job !== null);
			expect(leased).toHaveLength(20);
			expect(leased.filter((job) => job.tenantId === a.tenantId)).toHaveLength(15);
			expect(leased.filter((job) => job.tenantId === b.tenantId)).toHaveLength(5);
			expect((await service.claim(platform, batch.poolId, 'full')).result.reason).toBe(
				'pool_capacity',
			);
			const interactiveLease = (await service.claim(platform, interactive.poolId, 'interactive'))
				.result.job;
			expect(interactiveLease?.tenantId).toBe(b.tenantId);
			expect(interactiveLease?.jobId).toBe('interactive-b');
			expect(
				(await service.claim(platform, dedicated.poolId, 'dedicated')).result.job?.tenantId,
			).toBe(a.tenantId);
			if (!interactiveLease) throw new Error('Missing interactive lease');
			gateAvailable = false;
			await expect(
				service.start(platform, interactive.poolId, interactiveLease.leaseId, 'blocked-start'),
			).rejects.toMatchObject({ code: 'FAIR_ADMISSION_GATE_REQUIRED' });
			gateAvailable = true;
			const started = await service.start(
				platform,
				interactive.poolId,
				interactiveLease.leaseId,
				'start',
			);
			expect(started?.result.queueWaitMs).toBeGreaterThanOrEqual(0);
			expect(
				(await service.start(platform, interactive.poolId, interactiveLease.leaseId, 'start'))
					?.deduplicated,
			).toBe(true);
			await expect(
				service.start(platform, interactive.poolId, interactiveLease.leaseId, 'different-start'),
			).rejects.toMatchObject({ code: 'FAIR_LEASE_EXPIRED' });
			expect(
				(
					await service.complete(
						platform,
						interactive.poolId,
						interactiveLease.leaseId,
						'receipt',
						'complete',
					)
				)?.result.status,
			).toBe('completed');
			expect(
				(
					await service.complete(
						platform,
						interactive.poolId,
						interactiveLease.leaseId,
						'receipt',
						'complete',
					)
				)?.deduplicated,
			).toBe(true);
			changedReceipt = true;
			await expect(
				service.complete(
					platform,
					interactive.poolId,
					interactiveLease.leaseId,
					'receipt',
					'complete',
				),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			changedReceipt = false;
			expect(await service.observedQueueStats(b, interactiveJob.result.id)).toMatchObject({
				queued: 0,
				inFlight: 0,
				sampleCount: 1,
				p99QueueWaitMs: expect.any(Number),
			});
			const leaseTable = '"' + (prefix + 'nrj8n_fair_leases_f72').replace(/"/g, '""') + '"';
			await expect(
				db.query(`DELETE FROM ${leaseTable} WHERE lease_id=$1`, [interactiveLease.leaseId]),
			).rejects.toThrow('Fair scheduler lease history is immutable');
		}
	}, 60_000);
});
