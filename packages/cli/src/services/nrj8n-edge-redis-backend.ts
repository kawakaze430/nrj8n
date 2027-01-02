import type { RedisClientService } from '@n8n/backend-services';
import type { GlobalConfig } from '@n8n/config';
import type { EdgeRemoteCache } from 'n8n-core';

interface RedisPort {
	get(key: string): Promise<string | null>;
	set(key: string, value: string, mode: 'PX', ttlMs: number): Promise<unknown>;
}
/** Narrow adapter over the existing native Redis client. Never resets a shared
 * cache, enumerates arbitrary keys, or accepts caller-controlled namespaces. */
export class NativeEdgeRedisBackend implements EdgeRemoteCache {
	constructor(
		private readonly client: RedisPort,
		private readonly namespace: string,
	) {
		if (!/^[A-Za-z0-9_.:{}-]{1,128}$/.test(namespace))
			throw Error('Invalid configured cache namespace.');
	}
	static fromHost(redis: RedisClientService, config: GlobalConfig) {
		const prefix = redis.toValidPrefix(config.redis.prefix + ':nrj8n-f21');
		const client = redis.createClient({
			type: 'cache(n8n)',
			extraOptions: { enableOfflineQueue: false, maxRetriesPerRequest: 1, commandTimeout: 1000 },
		});
		return new NativeEdgeRedisBackend(client, prefix);
	}
	private key(digest: string) {
		if (!/^[a-f0-9]{64}$/.test(digest)) throw Error('Invalid scoped cache digest.');
		return this.namespace + ':' + digest;
	}
	async read(digest: string) {
		return await this.client.get(this.key(digest));
	}
	async write(digest: string, sealed: string, ttlMs: number) {
		if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 300000 || sealed.length > 350000)
			throw Error('Invalid edge cache entry.');
		await this.client.set(this.key(digest), sealed, 'PX', ttlMs);
	}
}
