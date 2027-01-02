import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	EdgeCachingService,
	EdgeCacheRuntime,
	edgeRequestBinding,
	edgeDigest,
	edgeP95,
	computeLatencyReductionPercent,
	type EdgeCacheAuthority,
	type VerifiedEdgeRequest,
	type EdgeRemoteCache,
} from 'n8n-core';
import Redis from 'ioredis';
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { NativeEdgeRedisBackend } from '@/services/nrj8n-edge-redis-backend';
describe('F21 real PostgreSQL policy, actual bounded cache and benchmarks', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('coalesces authorized reads, isolates actor/revision, denies revoked access, streams safely and stores observed p95', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			reader = { tenantId, actorId: 'reader' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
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
		const secret = randomBytes(32),
			remoteMap = new Map<string, string>();
		let unavailable = false,
			revoked = false,
			wrongScope = false,
			epoch = 'epoch-1',
			calls = 0,
			streamClosed = 0;
		const remote: EdgeRemoteCache = {
			read: async (key) => {
				if (unavailable) throw Error('offline');
				return await Promise.resolve(remoteMap.get(key) ?? null);
			},
			write: async (key, value) => {
				if (unavailable) throw Error('offline');
				remoteMap.set(key, value);
				await Promise.resolve();
			},
		};
		const authority: EdgeCacheAuthority = {
			authorize: async (p, w, r, a) =>
				await Promise.resolve(
					p.tenantId === tenantId &&
						w === 'workspace' &&
						r === 'route' &&
						!revoked &&
						(p.actorId === 'owner' || (p.actorId === 'reader' && a === 'read')),
				),
			resolve: async (p, w, r, ref) =>
				await Promise.resolve<VerifiedEdgeRequest>({
					tenantId: wrongScope ? other.tenantId : p.tenantId,
					actorId: p.actorId,
					workspaceId: w,
					routeRef: r,
					routeRevision: 'route-v1',
					requestRef: ref,
					requestDigest: edgeDigest(['payload', ref]),
					authEpoch: epoch,
					safeRead: true,
					cacheable: true,
					streamable: true,
					benchmarkFixture: ref === 'fixture',
					expiresAtMs: Date.now() + 60000,
				}),
			load: async (p, s, signal) => {
				calls++;
				await delay(20, undefined, { signal });
				return {
					binding: edgeRequestBinding(s),
					value: {
						actor: p.actorId,
						ref: s.requestRef,
						epoch: s.authEpoch,
						text: 'private-fixture-value',
					},
				};
			},
			async *stream(p, s, signal) {
				try {
					await delay(1, undefined, { signal });
					yield {
						binding: edgeRequestBinding(s),
						value: { actor: p.actorId, text: '\n\nevent: injected' },
					};
					await delay(1, undefined, { signal });
					yield { binding: edgeRequestBinding(s), value: { done: true } };
				} finally {
					streamClosed++;
				}
			},
		};
		const service = new EdgeCachingService(
			db,
			coordinator,
			authority,
			new EdgeCacheRuntime(secret, remote),
		);
		const policy = {
			workspaceId: 'workspace',
			routeRef: 'route',
			cacheBackend: 'hybrid-edge',
			ttlSeconds: 30,
		};
		await expect(
			service.create(owner, 'fake-p95', { ...policy, baselineP95Ms: 1000, optimizedP95Ms: 1 }),
		).rejects.toThrow();
		await expect(service.create(other, 'cross', policy)).rejects.toMatchObject({
			code: 'EDGE_ACCESS_DENIED',
		});
		const id = (await service.create(owner, 'create', policy)).result.id;
		expect((await service.create(owner, 'create', policy)).deduplicated).toBe(true);
		await expect(service.execute(other, id, { requestRef: 'read' })).rejects.toMatchObject({
			code: 'EDGE_NOT_FOUND',
		});
		wrongScope = true;
		await expect(service.execute(owner, id, { requestRef: 'read' })).rejects.toMatchObject({
			code: 'EDGE_SCOPE_MISMATCH',
		});
		wrongScope = false;
		const results = await Promise.all(
			Array.from(
				{ length: 24 },
				async () => await service.execute(owner, id, { requestRef: 'read' }),
			),
		);
		expect(calls).toBe(1);
		expect(results.every((r) => JSON.stringify(r.value).includes('owner'))).toBe(true);
		expect(remoteMap.size).toBe(1);
		expect([...remoteMap.values()][0]).not.toContain('private-fixture-value');
		const second = new EdgeCachingService(
			db,
			coordinator,
			authority,
			new EdgeCacheRuntime(secret, remote),
		);
		expect((await second.execute(owner, id, { requestRef: 'read' })).source).toBe('redis');
		expect(calls).toBe(1);
		expect((await second.execute(reader, id, { requestRef: 'read' })).value).toMatchObject({
			actor: 'reader',
		});
		expect(calls).toBe(2);
		revoked = true;
		await expect(service.execute(owner, id, { requestRef: 'read' })).rejects.toMatchObject({
			code: 'EDGE_ACCESS_DENIED',
		});
		revoked = false;
		epoch = 'epoch-2';
		expect((await service.execute(owner, id, { requestRef: 'read' })).value).toMatchObject({
			epoch: 'epoch-2',
		});
		expect(calls).toBe(3);
		unavailable = true;
		expect(await service.execute(owner, id, { requestRef: 'outage' })).toMatchObject({
			source: 'origin',
			remoteDegraded: true,
		});
		unavailable = false;
		const controller = new AbortController();
		const a = service.execute(owner, id, { requestRef: 'cancel' }, controller.signal),
			b = service.execute(owner, id, { requestRef: 'cancel' });
		controller.abort();
		await expect(a).rejects.toThrow();
		expect((await b).value).toMatchObject({ ref: 'cancel' });
		const frames: string[] = [];
		for await (const frame of service.stream(owner, id, { requestRef: 'stream' }))
			frames.push(frame);
		expect(frames).toHaveLength(3);
		expect(frames[0]).not.toContain('\n\nevent: injected');
		expect(frames[2]).toContain('event: done');
		for await (const frame of service.stream(owner, id, { requestRef: 'stream' })) {
			expect(frame).toContain('event: data');
			break;
		}
		expect(streamClosed).toBeGreaterThanOrEqual(1);
		await expect(
			service.benchmark(owner, id, 'not-fixture', { requestRef: 'normal', samples: 20 }),
		).rejects.toMatchObject({ code: 'EDGE_BENCHMARK_DENIED' });
		const report = (
			await service.benchmark(owner, id, 'benchmark', { requestRef: 'fixture', samples: 20 })
		).result;
		const named = (t: string) => '"' + (prefix + t).replaceAll('"', '""') + '"';
		const row = (
			await db.query<{
				baseline_json: number[];
				optimized_json: number[];
				baseline_p95_ms: number;
				optimized_p95_ms: number;
				measurement_kind: string;
			}>(
				`SELECT baseline_json,optimized_json,baseline_p95_ms,optimized_p95_ms,measurement_kind FROM ${named('nrj8n_perf_benchmark_runs_f21')} WHERE tenant_id=$1 AND id=$2`,
				[tenantId, report.id],
			)
		).rows[0];
		expect(row.baseline_json).toHaveLength(20);
		expect(row.optimized_json).toHaveLength(20);
		expect(row.measurement_kind).toBe('authorized_fixture');
		expect(row.baseline_p95_ms).toBe(edgeP95(row.baseline_json));
		expect(row.optimized_p95_ms).toBe(edgeP95(row.optimized_json));
		expect(report.reduction).toBe(
			computeLatencyReductionPercent(row.baseline_p95_ms, row.optimized_p95_ms),
		);
		expect(report.slaTargetMet).toBe(report.reduction >= 40);
		await expect(
			db.query(
				`UPDATE ${named('nrj8n_perf_benchmark_runs_f21')} SET reduction_percent=100 WHERE tenant_id=$1 AND id=$2`,
				[tenantId, report.id],
			),
		).rejects.toThrow();
		expect(
			(await service.update(owner, id, 'bypass', { version: 1, status: 'bypassed' })).result
				.version,
		).toBe(2);
		expect((await service.execute(owner, id, { requestRef: 'read' })).source).toBe('origin');
		expect((await service.execute(owner, id, { requestRef: 'read' })).source).toBe('origin');
		await service.update(owner, id, 'archived', { version: 2, status: 'archived' });
		await expect(service.execute(owner, id, { requestRef: 'read' })).rejects.toMatchObject({
			code: 'EDGE_ARCHIVED',
		});
	});
});
describe('F21 native Redis wire integration', () => {
	it.runIf(Boolean(process.env.NRJ8N_F21_REDIS_HOST))(
		'shares authenticated encrypted results through an actual Redis service',
		async () => {
			const client = new Redis({
				host: process.env.NRJ8N_F21_REDIS_HOST,
				port: 6379,
				lazyConnect: true,
				enableOfflineQueue: false,
				maxRetriesPerRequest: 1,
				commandTimeout: 1000,
			});
			await client.connect();
			try {
				expect(await client.ping()).toBe('PONG');
				const prefix = 'nrj8n-f21-test:' + randomUUID(),
					backend = new NativeEdgeRedisBackend(client, prefix),
					secret = randomBytes(32),
					key = edgeDigest(['actor', 'auth-rev']),
					other = edgeDigest(['other-actor', 'auth-rev']);
				const options = {
					ttlMs: 5000,
					authExpiresAt: Date.now() + 10000,
					cacheable: true,
					useRemote: true,
				};
				let origins = 0;
				const loader = async () => {
					origins++;
					return await Promise.resolve({ value: 'isolated-test-result' });
				};
				expect(
					(await new EdgeCacheRuntime(secret, backend).read(key, loader, options)).source,
				).toBe('origin');
				const sealed = await client.get(prefix + ':' + key);
				expect(sealed).not.toBeNull();
				expect(sealed).not.toContain('isolated-test-result');
				expect(await client.pttl(prefix + ':' + key)).toBeGreaterThan(0);
				expect(
					(await new EdgeCacheRuntime(secret, backend).read(key, loader, options)).source,
				).toBe('redis');
				expect(origins).toBe(1);
				await client.set(prefix + ':' + other, sealed ?? '', 'PX', 5000);
				expect(
					await new EdgeCacheRuntime(secret, backend).read(other, loader, options),
				).toMatchObject({ source: 'origin', remoteDegraded: true });
				expect(origins).toBe(2);
				await client.del(prefix + ':' + key, prefix + ':' + other);
				client.disconnect();
				expect(
					await new EdgeCacheRuntime(secret, backend).read(key, loader, options),
				).toMatchObject({ source: 'origin', remoteDegraded: true });
			} finally {
				client.disconnect();
			}
		},
	);
});
