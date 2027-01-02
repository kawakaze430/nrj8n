import { Logger } from '@n8n/backend-common';
import { RedisClientService } from '@n8n/backend-services';
import { installOutboundQuotaGovernor } from '@n8n/backend-network';
import { OnShutdown } from '@n8n/decorators';
import { Service } from '@n8n/di';
import { DataSource } from '@n8n/db';
import { DatabaseConfig } from '@n8n/config';
import {
	RedisRuntimeQuotaGovernor,
	activateRedisQuotaMode,
	createNrj8nQueryExecutor,
	projectRedisQuotaReceipts,
} from 'n8n-core';

/** Install a fail-closed gate before the native server starts accepting traffic.
 * Only enable dispatch after the durable PostgreSQL and Redis authority checks. */
@Service()
export class Nrj8nRedisGovernorBootstrap {
	private client: ReturnType<RedisClientService['createClient']> | undefined;
	private governor: RedisRuntimeQuotaGovernor | undefined;
	private active = false;
	private projecting = false;
	private timer: ReturnType<typeof setInterval> | undefined;
	private lastWarning = 0;

	constructor(
		private readonly redis: RedisClientService,
		private readonly source: DataSource,
		private readonly database: DatabaseConfig,
		private readonly logger: Logger,
	) {}

	prepare() {
		const raw = process.env.NRJ8N_F58_REDIS_POLICY;
		if (!raw || this.governor) return;
		const hex = process.env.NRJ8N_F58_QUOTA_PEPPER;
		if (!hex || !/^[a-f0-9]{64}$/i.test(hex))
			throw Error('F58 quota pepper must contain 32 persistent bytes.');
		const pepper = Buffer.from(hex, 'hex');
		try {
			const governor = new RedisRuntimeQuotaGovernor(raw, pepper, async (script, keys, args) => {
				const client = this.client;
				if (!client) throw Error('F58 Redis unavailable.');
				return await client.eval(script, keys.length, ...keys, ...args);
			});
			installOutboundQuotaGovernor({
				matches: (origin) => governor.matches(origin),
				begin: async (request) => {
					if (!this.active) throw Error('F58 quota authority is not active.');
					return await governor.begin(request);
				},
			});
			this.governor = governor;
		} finally {
			pepper.fill(0);
		}
	}

	async start() {
		this.prepare();
		const governor = this.governor;
		if (!governor || this.active) return;
		if (this.source.options.type !== 'postgres' || !this.source.isInitialized)
			throw Error('F58 PostgreSQL authority unavailable.');
		try {
			this.client = this.redis.createClient({
				type: 'rate-limit(n8n)',
				extraOptions: { enableOfflineQueue: false, maxRetriesPerRequest: 1, commandTimeout: 2500 },
			});
			const client = this.client;
			const ready = () => client.status === 'ready';
			if (!ready())
				await new Promise<void>((resolve, reject) => {
					const done = () => {
						clearTimeout(timer);
						client.off('ready', done);
						resolve();
					};
					const timer = setTimeout(() => {
						client.off('ready', done);
						reject(Error('F58 Redis not ready.'));
					}, 5000);
					client.once('ready', done);
					if (ready()) done();
				});
			await governor.verifyEpoch();
			const runner = this.source.createQueryRunner();
			try {
				await runner.connect();
				await runner.startTransaction('READ COMMITTED');
				await activateRedisQuotaMode(
					createNrj8nQueryExecutor(runner, this.database.tablePrefix),
					governor.modeMarker,
				);
				await runner.commitTransaction();
			} catch (error) {
				if (runner.isTransactionActive) await runner.rollbackTransaction();
				throw error;
			} finally {
				await runner.release();
			}
			this.active = true;
			this.timer = setInterval(() => {
				this.flushReceipts().catch(() => {
					this.logger.warn('F58 quota receipt projection unavailable; evidence retained in Redis');
				});
			}, 1000);
			this.timer.unref();
			await this.flushReceipts();
		} catch (error) {
			this.stop();
			throw error;
		}
	}

	private async flushReceipts() {
		const governor = this.governor;
		if (!this.active || !governor || this.projecting) return;
		this.projecting = true;
		try {
			const receipts = await governor.readReceipts();
			if (!receipts.length) return;
			const runner = this.source.createQueryRunner();
			try {
				await runner.connect();
				await runner.startTransaction('READ COMMITTED');
				await projectRedisQuotaReceipts(
					createNrj8nQueryExecutor(runner, this.database.tablePrefix),
					governor.modeMarker,
					receipts,
				);
				await runner.commitTransaction();
			} catch (error) {
				if (runner.isTransactionActive) await runner.rollbackTransaction();
				throw error;
			} finally {
				await runner.release();
			}
			// Never acknowledge before PostgreSQL commits. A lost Redis reply or
			// concurrent projector can only cause an idempotent replay.
			await governor.acknowledgeReceipts(receipts.map((receipt) => receipt.streamId));
		} catch {
			if (Date.now() - this.lastWarning >= 60000) {
				this.lastWarning = Date.now();
				this.logger.warn('F58 quota receipt projection unavailable; evidence retained in Redis');
			}
		} finally {
			this.projecting = false;
		}
	}

	@OnShutdown()
	stop() {
		this.active = false;
		if (this.timer) clearInterval(this.timer);
		this.timer = undefined;
		// Keep the gate installed while workers might still initiate network traffic.
		this.client?.disconnect();
		this.client = undefined;
	}
}
