import Redis from 'ioredis';
import nock from 'nock';
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Container } from '@n8n/di';
import { DataSource } from '@n8n/db';
import { DatabaseConfig } from '@n8n/config';
import { testDb } from '@n8n/backend-test-utils';
import {
	OutboundHttp,
	beginOutboundQuota,
	installOutboundQuotaGovernor,
	settleQuota,
	withOutboundQuotaCredential,
} from '@n8n/backend-network';
import {
	RedisRuntimeQuotaGovernor,
	redisQuotaEpochKey,
	redisQuotaEpochValue,
	redisQuotaConfigKey,
	redisQuotaConfigValue,
	redisQuotaReceiptCountKey,
	activateRedisQuotaMode,
	createNrj8nQueryExecutor,
	projectRedisQuotaReceipts,
} from 'n8n-core';

const prefix = 'nrj8n:f58:';
describe('F58 real Redis distributed runtime quota', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('shares actual rolling window across 50 independent Redis connections, priority and Retry-After; holds uncertain completions', async () => {
		if (Container.get(DataSource).options.type !== 'postgres') return;
		const url = process.env.NRJ8N_F58_REAL_REDIS;
		if (!url) throw Error('Required F58 real Redis service unavailable.');
		const redis = Array.from(
			{ length: 50 },
			() => new Redis(url, { maxRetriesPerRequest: 1, commandTimeout: 5000 }),
		);
		const namespace = 'f58-' + randomUUID().slice(0, 12),
			epoch = randomBytes(16).toString('hex'),
			pepper = randomBytes(32),
			key = redisQuotaEpochKey(namespace);
		const rawKey = 'fixture-shared-api-key-not-for-storage';
		const shared = {
			target: 'stripe',
			origin: 'https://api.stripe.test',
			identityMode: 'api-key',
			revision: 1,
			rps: 10,
			maxConcurrency: 50,
			maxQueued: 100,
			startSlackMs: 100,
			agePriorityMs: 1000,
			maxWaitMs: 30000,
		};
		const priority = {
			...shared,
			origin: 'https://priority.test',
			target: 'custom',
			maxConcurrency: 1,
			rps: 100,
			bindings: [
				{ credentialRef: 'high', groupId: 'unused', priority: 'high' },
				{ credentialRef: 'low', groupId: 'unused', priority: 'low' },
			],
		};
		const cooldown = {
			...shared,
			origin: 'https://cooldown.test',
			target: 'openai',
			rps: 10,
			maxConcurrency: 10,
		};
		const unknown = {
			...shared,
			origin: 'https://unknown.test',
			target: 'custom',
			identityMode: 'credential-group',
			maxConcurrency: 1,
			maxWaitMs: 500,
			bindings: [
				{ credentialRef: 'a', groupId: 'same-account' },
				{ credentialRef: 'b', groupId: 'same-account' },
			],
		};
		const config = JSON.stringify({
			namespace,
			epoch,
			policies: [shared, priority, cooldown, unknown],
		});
		const governors = redis.map(
			(client) =>
				new RedisRuntimeQuotaGovernor(
					config,
					pepper,
					async (script, keys, argv) => await client.eval(script, keys.length, ...keys, ...argv),
				),
		);
		try {
			await Promise.all(redis.map(async (client) => await client.ping()));
			expect(await redis[0].set(key, redisQuotaEpochValue(epoch, pepper), 'NX')).toBe('OK');
			const configKey = redisQuotaConfigKey(namespace);
			expect(await redis[0].set(configKey, redisQuotaConfigValue(config, pepper), 'NX')).toBe('OK');
			const countKey = redisQuotaReceiptCountKey(namespace);
			expect(await redis[0].set(countKey, '0', 'NX')).toBe('OK');
			await Promise.all(governors.map(async (governor) => await governor.verifyEpoch()));
			// Each represents an independent worker/pod: same API key via bearer
			// and Basic username is one global quota, not 50 local limiters.
			const wrongPepper = new RedisRuntimeQuotaGovernor(
				config,
				randomBytes(32),
				async (script, keys, argv) => await redis[0].eval(script, keys.length, ...keys, ...argv),
			);
			await expect(
				wrongPepper.begin({ origin: shared.origin, authorization: 'Bearer ' + rawKey }),
			).rejects.toThrow('epoch_mismatch');
			const drifted = new RedisRuntimeQuotaGovernor(
				JSON.stringify({
					namespace,
					epoch,
					policies: [
						shared,
						priority,
						cooldown,
						{
							...unknown,
							bindings: [
								{ credentialRef: 'a', groupId: 'wrong-account' },
								{ credentialRef: 'b', groupId: 'same-account' },
							],
						},
					],
				}),
				pepper,
				async (script, keys, argv) => await redis[0].eval(script, keys.length, ...keys, ...argv),
			);
			await expect(drifted.verifyEpoch()).rejects.toThrow('config_mismatch');
			await expect(
				drifted.begin({ origin: shared.origin, authorization: 'Bearer ' + rawKey }),
			).rejects.toThrow('config_mismatch');
			const timestamps: number[] = [];
			let nextWorker = 0;
			const uninstallNative = installOutboundQuotaGovernor({
				matches: (origin) => governors[0].matches(origin),
				begin: async (request) => await governors[nextWorker++ % governors.length].begin(request),
			});
			try {
				const mockUpstream = nock(shared.origin)
					.get('/native-fixture')
					.times(50)
					.reply(200, () => {
						timestamps.push(performance.now());
						return { ok: true };
					});
				const client = Container.get(OutboundHttp).requests();
				const results = await Promise.all(
					governors.map(
						async (_governor, index) =>
							await client.request({
								url: shared.origin + '/native-fixture',
								...(index % 2 === 0
									? { headers: { Authorization: 'Bearer ' + rawKey } }
									: { auth: { username: rawKey, password: '' } }),
							}),
					),
				);
				expect(results).toEqual(Array.from({ length: 50 }, () => ({ ok: true })));
				expect(mockUpstream.isDone()).toBe(true);
				expect(nextWorker).toBe(50);
			} finally {
				uninstallNative();
			}
			timestamps.sort((a, b) => a - b);
			expect(timestamps).toHaveLength(50);
			for (const time of timestamps)
				expect(timestamps.filter((t) => t >= time && t < time + 1000).length).toBeLessThanOrEqual(
					10,
				);
			expect(timestamps[49] - timestamps[0]).toBeGreaterThanOrEqual(3900);
			const storedKeys = await redis[0].keys(prefix + '{' + namespace + '}:*');
			expect(storedKeys.every((k) => !k.includes(rawKey))).toBe(true);
			for (const k of storedKeys) {
				const type = await redis[0].type(k);
				if (type === 'hash')
					expect(JSON.stringify(await redis[0].hgetall(k))).not.toContain(rawKey);
			}
			const receipts = await governors[0].readReceipts();
			expect(receipts).toHaveLength(100);
			expect(receipts.filter((receipt) => receipt.kind === 'consumed')).toHaveLength(50);
			expect(
				receipts.filter((receipt) => receipt.kind === 'completed' && receipt.status === 200),
			).toHaveLength(50);
			expect(new Set(receipts.map((receipt) => receipt.groupDigest)).size).toBe(1);
			expect(JSON.stringify(receipts)).not.toContain(rawKey);
			const runner = Container.get(DataSource).createQueryRunner();
			const modeMarker = governors[0].modeMarker;
			try {
				await runner.connect();
				await runner.startTransaction('READ COMMITTED');
				const db = createNrj8nQueryExecutor(runner, Container.get(DatabaseConfig).tablePrefix);
				await activateRedisQuotaMode(db, modeMarker);
				expect(await projectRedisQuotaReceipts(db, modeMarker, receipts)).toEqual({
					inserted: 100,
					verified: 100,
				});
				await runner.commitTransaction();
				// A replay after the committed transaction must be idempotent.
				await runner.startTransaction('READ COMMITTED');
				expect(await projectRedisQuotaReceipts(db, modeMarker, receipts)).toEqual({
					inserted: 0,
					verified: 100,
				});
				await runner.commitTransaction();
				const table =
					'"' +
					(Container.get(DatabaseConfig).tablePrefix + 'nrj8n_f58_runtime_receipts').replaceAll(
						'"',
						'""',
					) +
					'"';
				const stored = await db.query(`SELECT receipt_json FROM ${table} WHERE mode_marker=$1`, [
					modeMarker,
				]);
				expect(stored.rowCount).toBe(100);
				expect(JSON.stringify(stored.rows)).not.toContain(rawKey);
				await expect(
					db.query(`DELETE FROM ${table} WHERE mode_marker=$1`, [modeMarker]),
				).rejects.toThrow('immutable');
			} finally {
				if (runner.isTransactionActive) await runner.rollbackTransaction();
				await runner.release();
			}
			expect(await governors[0].acknowledgeReceipts(receipts.map((r) => r.streamId))).toBe(100);
			expect(await governors[1].acknowledgeReceipts(receipts.map((r) => r.streamId))).toBe(0);
			expect(await governors[0].readReceipts()).toEqual([]);
			expect(await redis[0].get(countKey)).toBe('0');
			// Priority queue does not reserve a second start while one real slot
			// is occupied. A high-priority arrival beats a younger low head.
			const credential = 'priority-key',
				first = await governors[0].begin({
					origin: priority.origin,
					authorization: 'Bearer ' + credential,
				});
			if (!first) throw Error('First permit missing.');
			const order: string[] = [];
			const low = governors[1]
				.begin({
					origin: priority.origin,
					credentialRef: 'low',
					authorization: 'Bearer ' + credential,
				})
				.then(async (permit) => {
					if (!permit) throw Error('Low permit');
					order.push('low');
					await permit.complete(200, null);
				});
			await sleep(50);
			const high = governors[2]
				.begin({
					origin: priority.origin,
					credentialRef: 'high',
					authorization: 'Bearer ' + credential,
				})
				.then(async (permit) => {
					if (!permit) throw Error('High permit');
					order.push('high');
					await permit.complete(200, null);
				});
			await sleep(75);
			expect(order).toEqual([]);
			await first.complete(200, null);
			await Promise.all([low, high]);
			expect(order).toEqual(['high', 'low']);
			// Native hook path stores Retry-After before releasing the slot.
			const uninstall = installOutboundQuotaGovernor(governors[0]);
			try {
				const permit = await beginOutboundQuota(cooldown.origin, {
					Authorization: 'Bearer cooldown-key',
				});
				if (!permit) throw Error('Cooldown permit missing.');
				await permit.observeHeaders(429, '1');
				const before = performance.now();
				await settleQuota(permit, 429, { 'retry-after': '1' }, true);
				const next = await governors[3].begin({
					origin: cooldown.origin,
					authorization: 'Bearer cooldown-key',
				});
				if (!next) throw Error('Post-cooldown permit missing.');
				expect(performance.now() - before).toBeGreaterThanOrEqual(950);
				await next.complete(200, null);
				// Stable OAuth account binding, not rotating bearer, determines
				// the same concurrency group. A lost response retains its slot.
				const lost = await withOutboundQuotaCredential(
					'a',
					async () =>
						await beginOutboundQuota(unknown.origin, { Authorization: 'Bearer first-token' }),
				);
				if (!lost) throw Error('Lost permit missing.');
				await lost.unknown();
				await expect(
					governors[4].begin({
						origin: unknown.origin,
						credentialRef: 'b',
						authorization: 'Bearer rotated-token',
					}),
				).rejects.toThrow(/queue[_ ]timeout/);
				await expect(
					governors[4].begin({ origin: unknown.origin, authorization: 'Bearer rotated-token' }),
				).rejects.toThrow('credential scope');
				await expect(
					governors[4].begin({
						origin: 'http://api.stripe.test',
						authorization: 'Bearer ' + rawKey,
					}),
				).rejects.toThrow('origin not allowed');
			} finally {
				uninstall();
			}
			// Loss of an active/rolling-window data structure cannot silently reset limits.
			const rolling = storedKeys.find((k) => k.endsWith(':starts'));
			if (!rolling) throw Error('Missing rolling quota state.');
			await redis[0].del(rolling);
			await expect(
				governors[0].begin({ origin: shared.origin, authorization: 'Bearer ' + rawKey }),
			).rejects.toThrow('state_lost');
			const laterReceipts = await governors[0].readReceipts();
			expect(laterReceipts.some((r) => r.kind === 'unknown')).toBe(true);
			expect(laterReceipts.some((r) => r.kind === 'headers429' && r.status === 429)).toBe(true);
			await redis[0].del(countKey);
			await expect(governors[0].verifyEpoch()).rejects.toThrow('audit_state_lost');
			await expect(
				governors[0].begin({ origin: cooldown.origin, authorization: 'Bearer cooldown-key' }),
			).rejects.toThrow('audit_state_lost');
			// A missing immutable mapping cannot silently reinitialize admission.
			await redis[0].del(configKey);
			await expect(
				governors[0].begin({ origin: shared.origin, authorization: 'Bearer ' + rawKey }),
			).rejects.toThrow('config_mismatch');
			// Loss of the deployment epoch is fail-closed, not a fresh bucket.
			await redis[0].del(key);
			await expect(
				governors[0].begin({ origin: shared.origin, authorization: 'Bearer ' + rawKey }),
			).rejects.toThrow('epoch_mismatch');
		} finally {
			nock.cleanAll();
			try {
				const keys = await redis[0].keys(prefix + '{' + namespace + '}:*');
				if (keys.length) await redis[0].del(...keys);
			} finally {
				for (const client of redis) client.disconnect();
				pepper.fill(0);
			}
		}
	}, 90000);
});
