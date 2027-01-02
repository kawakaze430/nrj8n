import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import {
	EdgeCacheRuntime,
	BoundedEdgeLru,
	edgeDigest,
	canonicalEdgeValue,
	sealEdgeValue,
	openEdgeValue,
	streamEdgeFrames,
	edgeP95,
	type EdgeRemoteCache,
} from '../../../prod-batch-5/features/r03-f21-edge-runtime';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-5/features/r03-f21-edge-caching';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F21 (edge-caching) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000012100-CreateNrj8nR03F21Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_perf_benchmark_runs_f21');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-5/features/r03-f21-edge-caching.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F21 bounded edge runtime', () => {
	it('coalesces, encrypts across processes, binds tenant/actor/epoch keys and falls back safely', async () => {
		const secret = randomBytes(32),
			keys = new Map<string, string>(),
			remote: EdgeRemoteCache = {
				read: async (key) => await Promise.resolve(keys.get(key) ?? null),
				write: async (key, value) => {
					keys.set(key, value);
					return await Promise.resolve();
				},
			};
		const cache = new EdgeCacheRuntime(secret, remote),
			scope = edgeDigest(['tenant', 'actor', 'scope-v1']),
			different = edgeDigest(['tenant', 'other', 'scope-v1']);
		let calls = 0;
		const load = async (signal: AbortSignal) => {
			calls++;
			await delay(10, undefined, { signal });
			return { result: 'fixture' };
		};
		const options = {
			ttlMs: 5000,
			authExpiresAt: Date.now() + 10000,
			cacheable: true,
			useRemote: true,
		};
		const values = await Promise.all(
			Array.from({ length: 100 }, async () => await cache.read(scope, load, options)),
		);
		expect(calls).toBe(1);
		expect(values).toHaveLength(100);
		expect(keys.get(scope)).not.toContain('fixture');
		expect((await new EdgeCacheRuntime(secret, remote).read(scope, load, options)).source).toBe(
			'redis',
		);
		expect(calls).toBe(1);
		keys.set(different, keys.get(scope) ?? '');
		expect(await new EdgeCacheRuntime(secret, remote).read(different, load, options)).toMatchObject(
			{ source: 'origin', remoteDegraded: true },
		);
		expect(calls).toBe(2);
		const blocked = new AbortController(),
			a = cache.read(edgeDigest('cancel'), load, { ...options, signal: blocked.signal }),
			b = cache.read(edgeDigest('cancel'), load, options);
		blocked.abort();
		await expect(a).rejects.toThrow();
		await expect(b).resolves.toMatchObject({ value: { result: 'fixture' } });
		expect(cache.stats().flights).toBe(0);
	});
	it('bounds memory/TTL, rejects secret, scope and ciphertext tampering, and computes real nearest-rank samples', () => {
		const secret = randomBytes(32),
			key = edgeDigest('a'),
			now = Date.now(),
			sealed = sealEdgeValue(key, canonicalEdgeValue({ x: 3 }), now + 5000, secret);
		expect(openEdgeValue(key, sealed, secret, now)).toMatchObject({ raw: '{"x":3}' });
		expect(openEdgeValue(edgeDigest('other'), sealed, secret, now)).toBeNull();
		expect(openEdgeValue(key, sealed, randomBytes(32), now)).toBeNull();
		expect(openEdgeValue(key, sealed + 'x', secret, now)).toBeNull();
		expect(openEdgeValue(key, sealed, secret, now + 5000)).toBeNull();
		const lru = new BoundedEdgeLru(2, 1024);
		lru.set('a', 'x', now + 1000, now);
		lru.set('b', 'y', now + 1000, now);
		expect(lru.get('a', now)).toBe('x');
		lru.set('c', 'z', now + 1000, now);
		expect(lru.get('b', now)).toBeNull();
		expect(lru.get('a', now + 1000)).toBeNull();
		expect(() => canonicalEdgeValue(JSON.parse('{"__proto__":{"bad":1}}'))).toThrow();
		expect(() => canonicalEdgeValue('x'.repeat(262145))).toThrow();
		expect(edgeP95(Array.from({ length: 100 }, (_, i) => i + 1))).toBe(95);
	});
	it('streams with backpressure and bounded JSON frames, and cancels unfinished origin work', async () => {
		let closed = 0,
			produced = 0;
		const source = async function* (signal: AbortSignal) {
			try {
				for (let i = 0; i < 10; i++) {
					await delay(1, undefined, { signal });
					produced++;
					yield { i, data: '\n\nevent: bad' };
				}
			} finally {
				closed++;
			}
		};
		const frames = streamEdgeFrames(source);
		const first = await frames.next();
		expect(first.value).not.toContain('\n\nevent: bad');
		expect(produced).toBe(1);
		await frames.return(undefined);
		await delay(10);
		expect(closed).toBe(1);
		const secret = randomBytes(32),
			runtime = new EdgeCacheRuntime(secret, undefined, new BoundedEdgeLru(), 20);
		await expect(
			runtime.read(
				edgeDigest('timeout'),
				async (signal) => {
					await delay(100, undefined, { signal });
					return {};
				},
				{ ttlMs: 5000, authExpiresAt: Date.now() + 1000, cacheable: true, useRemote: false },
			),
		).rejects.toThrow();
	});
});
