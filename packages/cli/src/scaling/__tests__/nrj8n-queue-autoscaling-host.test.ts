import type { LicenseState, Logger } from '@n8n/backend-common';
import type { DatabaseConfig, GlobalConfig } from '@n8n/config';
import type { DataSource, EntityManager } from '@n8n/db';
import type {
	InstanceSettings,
	KubernetesQueueAutoscaler,
	QueueModeAutoscalingService,
	SqlQueryExecutor,
} from 'n8n-core';
import { mock } from 'vitest-mock-extended';
import type { ScalingService } from '@/scaling/scaling.service';
import { Nrj8nQueueAutoscalingHost } from '@/scaling/nrj8n-queue-autoscaling-host';

describe('F06 opted-in leader scheduler', () => {
	it('does not tick without opt-in; reconciles and dispatches once as leader, stops on stepdown and shutdown', async () => {
		vi.useFakeTimers();
		const old = process.env.NRJ8N_F06_AUTO_TICK,
			oldConfig = process.env.NRJ8N_F06_KUBERNETES;
		const source = mock<DataSource>({
			isInitialized: true,
			options: { type: 'postgres' },
			manager: mock<EntityManager>(),
		});
		const global = mock<GlobalConfig>({ executions: { mode: 'queue' } });
		let leader = true;
		const instance = mock<InstanceSettings>();
		Object.defineProperty(instance, 'isLeader', { get: () => leader });
		const host = new Nrj8nQueueAutoscalingHost(
			source,
			mock<DatabaseConfig>(),
			global,
			mock<LicenseState>(),
			mock<ScalingService>(),
			instance,
			mock<Logger>(),
		);
		const service = mock<QueueModeAutoscalingService>(),
			provider = mock<KubernetesQueueAutoscaler>(),
			db = mock<SqlQueryExecutor>();
		const binding = {
			tenantId: 'project',
			poolName: 'pool',
			namespace: 'nrj8n',
			deployment: 'workers',
			deploymentUid: 'deployment-1',
			maxWorkers: 10,
			configureActors: ['owner'],
			workerActors: ['worker'],
		};
		process.env.NRJ8N_F06_KUBERNETES = JSON.stringify({
			apiBase: 'https://kubernetes.example.test',
			tokenEnv: 'F06_TOKEN',
			bindings: [binding],
		});
		vi.spyOn(
			host as unknown as {
				acl: (manager: EntityManager, p: unknown, b: unknown) => Promise<boolean>;
			},
			'acl',
		).mockResolvedValue(true);
		vi.spyOn(host, 'context').mockReturnValue({ service, provider, db });
		service.findByQueue.mockResolvedValue({
			id: 'policy',
			queueName: 'jobs-pool',
			version: 1,
			status: 'active',
			policy: {
				queueName: 'jobs-pool',
				minWorkers: 1,
				maxWorkers: 10,
				targetJobsPerWorker: 1,
				memoryCeilingMb: 512,
				scaleUpStep: 5,
				scaleDownStep: 2,
				cooldownMs: 60000,
				telemetryMaxAgeMs: 10000,
				lastScaleAtMs: null,
				lastDecision: null,
			},
			intent: null,
		});
		service.reconcile.mockResolvedValue({
			result: { id: 'policy', version: 2, reason: 'scale_up', intentId: 'intent' },
			deduplicated: false,
		});
		try {
			delete process.env.NRJ8N_F06_AUTO_TICK;
			host.start();
			await vi.advanceTimersByTimeAsync(2000);
			expect(service.reconcile).not.toHaveBeenCalled();
			process.env.NRJ8N_F06_AUTO_TICK = 'true';
			host.start();
			await vi.advanceTimersByTimeAsync(1000);
			expect(service.reconcile).toHaveBeenCalledWith(
				{ tenantId: 'project', actorId: 'worker' },
				'policy',
				'f06-tick:policy:1',
				1,
			);
			expect(service.dispatch).toHaveBeenCalledTimes(1);
			leader = false;
			await vi.advanceTimersByTimeAsync(15000);
			expect(service.dispatch).toHaveBeenCalledTimes(1);
			host.stop();
			leader = true;
			await vi.advanceTimersByTimeAsync(60000);
			expect(service.dispatch).toHaveBeenCalledTimes(1);
		} finally {
			host.stop();
			if (old === undefined) delete process.env.NRJ8N_F06_AUTO_TICK;
			else process.env.NRJ8N_F06_AUTO_TICK = old;
			if (oldConfig === undefined) delete process.env.NRJ8N_F06_KUBERNETES;
			else process.env.NRJ8N_F06_KUBERNETES = oldConfig;
			vi.useRealTimers();
			vi.restoreAllMocks();
		}
	});
});
