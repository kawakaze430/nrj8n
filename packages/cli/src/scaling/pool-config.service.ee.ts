import type { ProjectPoolSettingsResponse, UpdateProjectPoolSettingsDto } from '@n8n/api-types';
import { LicenseState } from '@n8n/backend-common';
import { GlobalConfig } from '@n8n/config';
import { ProjectPoolSettingsRepository } from '@n8n/db';
import { Service } from '@n8n/di';
import { ForbiddenError, ServiceUnavailableError } from '@n8n/errors';
import { reservedQueueOwner } from 'n8n-core';
import type { IWorkflowExecutionDataProcess } from 'n8n-workflow';

import { CacheService } from '@n8n/backend-services';

import { DEFAULT_QUEUE_NAME, poolQueueName } from './queue-name';
import { WorkerPoolsService } from './worker-pools.service.ee';

/**
 * Single resolution seam for routing executions to worker pools.
 *
 * The eventual precedence ladder is:
 *   workflow override > project per-category > project default > instance default > system queue
 * The MVP implements exactly one rung (project default). Re-introducing the other rungs later is a
 * change inside `resolvePoolForExecution`, not a re-spread across call sites.
 */
@Service()
export class PoolConfigService {
	constructor(
		private readonly projectPoolSettingsRepository: ProjectPoolSettingsRepository,
		private readonly cacheService: CacheService,
		private readonly workerPoolsService: WorkerPoolsService,
		private readonly globalConfig: GlobalConfig,
		private readonly licenseState: LicenseState,
	) {}

	/**
	 * Resolve the queue an execution should run on. Returns the project's default pool when worker
	 * pools are enabled and licensed; otherwise the system default queue. The pool queue is used
	 * even when no worker has registered the pool: executions then wait on the queue, matching
	 * plain queue mode with no workers deployed.
	 */
	async resolvePoolForExecution(
		data: Pick<IWorkflowExecutionDataProcess, 'projectId'>,
	): Promise<{ queueName: string; poolName: string | undefined }> {
		const systemDefault = { queueName: DEFAULT_QUEUE_NAME, poolName: undefined };

		if (!this.globalConfig.queue.workerPool.enabled) return systemDefault;
		if (!this.licenseState.isWorkerPoolsLicensed()) return systemDefault;
		if (!data.projectId) return systemDefault;

		const pool = await this.getProjectDefaultPool(data.projectId);
		if (!pool) return systemDefault;
		// An F06-controlled worker deployment is exclusive to its configured project.
		// A legacy shared assignment must never route another tenant into it.
		try {
			const owner = reservedQueueOwner(process.env.NRJ8N_F06_KUBERNETES, pool);
			if (owner !== undefined && owner !== data.projectId) return systemDefault;
		} catch {
			return systemDefault;
		}

		return { queueName: poolQueueName(pool), poolName: pool };
	}

	async getProjectPoolSettings(projectId: string): Promise<ProjectPoolSettingsResponse> {
		const [defaultPool, availablePools] = await Promise.all([
			this.getProjectDefaultPool(projectId),
			this.workerPoolsService.getAvailablePools(),
		]);

		return { defaultPool: defaultPool ?? null, availablePools };
	}

	async setProjectPoolSettings(
		projectId: string,
		patch: UpdateProjectPoolSettingsDto,
	): Promise<ProjectPoolSettingsResponse> {
		const defaultPool = patch.defaultPool ? patch.defaultPool : null;
		if (defaultPool !== null) {
			let owner: string | undefined;
			try {
				owner = reservedQueueOwner(process.env.NRJ8N_F06_KUBERNETES, defaultPool);
			} catch {
				throw new ServiceUnavailableError('Dedicated worker pool configuration is invalid.');
			}
			if (owner !== undefined && owner !== projectId) {
				throw new ForbiddenError('This dedicated worker pool belongs to another project.');
			}
		}

		await this.projectPoolSettingsRepository.setDefaultPool(projectId, defaultPool);
		await this.cacheService.delete(this.cacheKey(projectId));

		const availablePools = await this.workerPoolsService.getAvailablePools();
		return { defaultPool, availablePools };
	}

	private cacheKey(projectId: string): string {
		return `projectPool:${projectId}`;
	}

	private async getProjectDefaultPool(projectId: string): Promise<string | undefined> {
		const cacheKey = this.cacheKey(projectId);

		const cached = await this.cacheService.get<string>(cacheKey);
		if (cached !== undefined) return cached || undefined;

		const pool = await this.projectPoolSettingsRepository.getDefaultPool(projectId);
		void this.cacheService.set(cacheKey, pool ?? '');
		return pool ?? undefined;
	}
}
