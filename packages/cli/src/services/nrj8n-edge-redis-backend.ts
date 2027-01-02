import type { RedisClientService } from '@n8n/backend-services';
import { createHash } from 'node:crypto';
import Redis, { type RedisOptions, type ClusterOptions } from 'ioredis';
import type { GlobalConfig } from '@n8n/config';
import type { EdgeRemoteCache } from 'n8n-core';

interface RedisPort {
	get(key: string): Promise<string | null>;
	set(key: string, value: string, mode: 'PX', ttlMs: number): Promise<unknown>;
	disconnect?(): void;
}
/** Narrow adapter over the existing native Redis client. Never resets a shared
 * cache, enumerates arbitrary keys, or accepts caller-controlled namespaces. */
export class NativeEdgeRedisBackend implements EdgeRemoteCache {
	constructor(
		private readonly client: RedisPort,
		private readonly namespace: string,
		private readonly owned = false,
	) {
		if (!/^[A-Za-z0-9_.:{}-]{1,128}$/.test(namespace))
			throw Error('Invalid configured cache namespace.');
	}
	/** Optional cache connections must not trigger the mandatory queue Redis client's
	 * process-exit policy or health state. Use the same operator configuration
	 * with an isolated, nonfatal Redis/Cluster client. */
	static fromHost(_redis: RedisClientService, config: GlobalConfig) {
		const settings = config.queue.bull.redis;
		const prefix =
			'nrj8n-f21:' + createHash('sha256').update(config.redis.prefix).digest('hex').slice(0, 24);
		const options: RedisOptions = {
			host: settings.host,
			port: settings.port,
			username: settings.username,
			password: settings.password,
			db: settings.db,
			protocol: 2,
			lazyConnect: true,
			enableReadyCheck: false,
			enableOfflineQueue: false,
			maxRetriesPerRequest: 1,
			commandTimeout: 1000,
			connectTimeout: 1000,
			retryStrategy: () => 1000,
			family: settings.dualStack ? 0 : 4,
			...(settings.tls
				? {
						tls: {
							servername: settings.tlsConfig.serverName || undefined,
							rejectUnauthorized: settings.tlsConfig.rejectUnauthorized,
						},
					}
				: {}),
		};
		const cluster = settings.clusterNodes
			.split(',')
			.map((v) => v.trim())
			.filter(Boolean)
			.map((v) => {
				const match = /^(?:\[([0-9a-fA-F:]+)\]|([A-Za-z0-9_.-]+)):([0-9]{1,5})$/.exec(v),
					port = Number(match?.[3]);
				if (!match || port < 1 || port > 65535) throw Error('Invalid Redis cluster node.');
				return { host: match[1] ?? match[2], port };
			});
		if (cluster.length && settings.db !== 0)
			throw Error('Redis cluster cache requires database 0.');
		const clusterOptions: ClusterOptions = {
			redisOptions: options,
			lazyConnect: true,
			enableOfflineQueue: false,
			maxRedirections: 2,
			slotsRefreshTimeout: 1000,
			clusterRetryStrategy: () => 1000,
			slotsRefreshInterval: settings.slotsRefreshInterval,
		};
		if (settings.dnsResolveStrategy === 'NONE')
			clusterOptions.dnsLookup = (address, dns) => dns(null, address);
		const client = cluster.length ? new Redis.Cluster(cluster, clusterOptions) : new Redis(options);
		// The edge runtime reports remoteDegraded and falls back to encrypted local
		// results; never terminate the process on this optional connection.
		client.on('error', () => {});
		return new NativeEdgeRedisBackend(client, prefix, true);
	}
	close() {
		if (this.owned) this.client.disconnect?.();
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
