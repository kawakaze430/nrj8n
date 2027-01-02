import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	RateGovernorService,
	activateRedisQuotaMode,
	Nrj8nMutationCoordinator,
	type GovernorAuthorizer,
	type QuotaBindingProvider,
	type GovernorReceiptProvider,
	type GovernorReceipt,
} from 'n8n-core';
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

describe('F58 shared PostgreSQL upstream quota and receipt cooldown', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('latches exactly one Redis namespace on an empty compatibility authority and rejects a different marker', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') return;
		const runner = source.createQueryRunner(),
			prefix = Container.get(DatabaseConfig).tablePrefix;
		try {
			await runner.connect();
			await runner.startTransaction('READ COMMITTED');
			const db = createNrj8nQueryExecutor(runner, prefix),
				marker = 'a'.repeat(64);
			await activateRedisQuotaMode(db, marker);
			await activateRedisQuotaMode(db, marker);
			await expect(activateRedisQuotaMode(db, 'b'.repeat(64))).rejects.toMatchObject({
				code: 'GOVERNOR_MODE_CONFLICT',
			});
			const table = '"' + (prefix + 'nrj8n_f58_runtime_mode').replaceAll('"', '""') + '"';
			const row = (
				await db.query<{ mode: string; redis_marker: string }>(
					'SELECT mode,redis_marker FROM ' + table,
				)
			).rows[0];
			expect(row).toEqual({ mode: 'redis', redis_marker: marker });
			await expect(
				db.query('UPDATE ' + table + " SET mode='postgres',redis_marker=NULL"),
			).rejects.toThrow('Unsafe quota authority transition');
		} finally {
			if (runner.isTransactionActive) await runner.rollbackTransaction();
			await runner.release();
		}
	});
	it('shares one global credential quota between tenants, honors 429 cooldown and bounds 50 concurrent acquisition attempts', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const prefix = Container.get(DatabaseConfig).tablePrefix;
		const a = { tenantId: randomUUID(), actorId: 'worker-a' },
			b = { tenantId: randomUUID(), actorId: 'worker-b' },
			credentialA = 'ref-a',
			credentialB = 'ref-b';
		const policy = {
			target: 'stripe' as const,
			quotaGroupId: 'fixture-shared-' + randomUUID(),
			revision: 1,
			rps: 10,
			maxConcurrency: 50,
			maxQueued: 100,
			startSlackMs: 100,
			agePriorityMs: 10000,
		};
		const authorizer: GovernorAuthorizer = async (p, ref, t) =>
			t === 'stripe' &&
			((p.tenantId === a.tenantId && ref === credentialA) ||
				(p.tenantId === b.tenantId && ref === credentialB));
		const resolve: QuotaBindingProvider = async (p, ref, t) =>
			t === 'stripe'
				? { tenantId: p.tenantId, credentialRef: ref, policy, highestPriorityRank: 0 }
				: null;
		const receipts = new Map<string, GovernorReceipt>();
		const readReceipt: GovernorReceiptProvider = async (_p, _r, _permit, id) =>
			receipts.get(id) ?? null;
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
			const service = new RateGovernorService(
				db,
				coordinator,
				authorizer,
				resolve,
				readReceipt,
				randomBytes(32),
			);
			const firstInput = {
				upstreamTarget: 'stripe',
				credentialRef: credentialA,
				requestId: 'first',
				priority: 'critical',
			};
			const first = (await service.create(a, 'first', firstInput)).result;
			expect((await service.create(a, 'first', firstInput)).deduplicated).toBe(true);
			await expect(
				service.create(a, 'first', { ...firstInput, priority: 'normal' }),
			).rejects.toMatchObject({ code: 'IDEMPOTENCY_PAYLOAD_CONFLICT' });
			const later = (
				await service.create(b, 'later', {
					upstreamTarget: 'stripe',
					credentialRef: credentialB,
					requestId: 'later',
					priority: 'normal',
				})
			).result;
			expect(await service.getById(b, first.id)).toBeNull();
			expect((await service.tryAcquire(b, later.id, 'wait-head'))?.result.reason).toBe(
				'priority_wait',
			);
			const switchRunner = source.createQueryRunner();
			try {
				await switchRunner.connect();
				await switchRunner.startTransaction('READ COMMITTED');
				await expect(
					activateRedisQuotaMode(createNrj8nQueryExecutor(switchRunner, prefix), 'a'.repeat(64)),
				).rejects.toMatchObject({ code: 'GOVERNOR_MODE_ACTIVE' });
			} finally {
				if (switchRunner.isTransactionActive) await switchRunner.rollbackTransaction();
				await switchRunner.release();
			}
			const acquired = (await service.tryAcquire(a, first.id, 'acquire'))?.result;
			if (!acquired?.allowed || !acquired.permitId) throw new Error('Missing first quota permit');
			expect(await service.consumePermit(a, first.id, acquired.permitId)).toBe(true);
			expect(await service.consumePermit(a, first.id, acquired.permitId)).toBe(false);
			const receipt: GovernorReceipt = {
				tenantId: a.tenantId,
				requestId: first.requestId,
				permitId: acquired.permitId,
				target: 'stripe',
				receiptId: 'receipt-429',
				httpStatus: 429,
				finishedAtMs: Date.now(),
				retryAfter: '3',
			};
			receipts.set(receipt.receiptId, receipt);
			expect(
				(await service.complete(a, first.id, acquired.permitId, receipt.receiptId, 'complete'))
					?.result.receipt?.httpStatus,
			).toBe(429);
			expect(
				(await service.complete(a, first.id, acquired.permitId, receipt.receiptId, 'complete'))
					?.deduplicated,
			).toBe(true);
			expect((await service.tryAcquire(b, later.id, 'cooldown'))?.result.reason).toBe(
				'retry_after',
			);
			// Clear the already queued lower-priority item, then use the observed real
			// cooldown rather than pretending elapsed time from local JavaScript.
			await service.remove(b, later.id, 'cancel-later');
			await sleep(3200);
			const queued = await Promise.all(
				Array.from({ length: 50 }, async (_, i) => {
					const p = i % 2 === 0 ? a : b,
						credentialRef = i % 2 === 0 ? credentialA : credentialB;
					return {
						p,
						result: (
							await service.create(p, 'enqueue-' + i, {
								upstreamTarget: 'stripe',
								credentialRef,
								requestId: 'req-' + i,
								priority: 'normal',
							})
						).result,
					};
				}),
			);
			const attempts = await Promise.all(
				queued.map(async ({ p, result }, i) => await service.tryAcquire(p, result.id, 'try-' + i)),
			);
			expect(attempts.some((x) => x?.result.allowed)).toBe(true);
			const groupTable =
				'"' + (prefix + 'nrj8n_upstream_quota_groups_f58').replace(/"/g, '""') + '"';
			const requestTable =
				'"' + (prefix + 'nrj8n_distributed_rate_governor_f58').replace(/"/g, '""') + '"';
			const groups = await db.query<{ observed_429_count: string; group_key: string }>(
				`SELECT group_key,observed_429_count FROM ${groupTable}`,
			);
			const g = groups.rows.find((r) => Number(r.observed_429_count) === 1);
			if (!g) throw new Error('Missing shared quota group');
			expect(JSON.stringify(groups.rows)).not.toContain(policy.quotaGroupId);
			const admitted = await db.query<{ admitted_at_ms: string }>(
				`SELECT admitted_at_ms FROM ${requestTable} WHERE group_key=$1 AND admitted_at_ms IS NOT NULL ORDER BY admitted_at_ms`,
				[g.group_key],
			);
			const times = admitted.rows.map((r) => Number(r.admitted_at_ms));
			for (const t of times)
				expect(times.filter((x) => x > t - 1100 && x <= t).length).toBeLessThanOrEqual(10);
			expect(
				(
					await db.query(`SELECT id FROM ${requestTable} WHERE group_key=$1 AND status='queued'`, [
						g.group_key,
					])
				).rowCount,
			).toBeGreaterThan(0);
			await expect(
				db.query(`DELETE FROM ${requestTable} WHERE group_key=$1`, [g.group_key]),
			).rejects.toThrow('Quota request history cannot be deleted');
		}
	}, 60_000);
});
