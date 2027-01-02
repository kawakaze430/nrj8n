import { LicenseState } from '@n8n/backend-common';
import { createTeamProject, linkUserToProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig, GlobalConfig } from '@n8n/config';
import { DataSource, ProjectPoolSettingsRepository } from '@n8n/db';
import { Container } from '@n8n/di';
import Bull from 'bull';
import { randomUUID } from 'node:crypto';
import { vi } from 'vitest';
import { PoolConfigService } from '@/scaling/pool-config.service.ee';
import { ScalingService } from '@/scaling/scaling.service';
import type { JobData } from '@/scaling/scaling.types';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-queue-autoscaling'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
describe('F06 native queue autoscaling with real Bull/Redis and PostgreSQL', () => {
	it('uses an exclusive native queue and durable deployment CAS; recovers a lost reply without another scale effect', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') return;
		const redis = process.env.NRJ8N_F06_REAL_REDIS;
		if (!redis) throw Error('Required F06 real Redis service unavailable.');
		const [owner, worker, other] = await Promise.all([
			createOwner(),
			createMember(),
			createMember(),
		]);
		const [project, foreign] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, other),
		]);
		await linkUserToProject(worker, project, 'project:admin');
		await linkUserToProject(other, project, 'project:admin');
		const pool = 'f06-' + randomUUID().slice(0, 8),
			queueName = 'jobs-' + pool,
			queue = new Bull<JobData>(queueName, redis),
			binding = {
				tenantId: project.id,
				poolName: pool,
				namespace: 'nrj8n-tests',
				deployment: 'workers',
				deploymentUid: randomUUID(),
				maxWorkers: 8,
				allowScaleDown: false,
				configureActors: [owner.id],
				workerActors: [worker.id],
			};
		const envs = ['NRJ8N_F06_KUBERNETES', 'F06_TEST_TOKEN'] as const,
			oldEnv = new Map(envs.map((k) => [k, process.env[k]])),
			global = Container.get(GlobalConfig),
			oldMode = global.executions.mode,
			oldEnabled = global.queue.workerPool.enabled;
		const kube = {
			apiVersion: 'apps/v1',
			kind: 'Deployment',
			metadata: {
				uid: binding.deploymentUid,
				name: binding.deployment,
				namespace: binding.namespace,
				resourceVersion: '1',
				generation: 1,
				labels: { 'nrj8n.dev/tenant': project.id, 'nrj8n.dev/queue': queueName },
				annotations: {} as Record<string, string>,
			},
			spec: { replicas: 2, template: { spec: { terminationGracePeriodSeconds: 300 } } },
			status: {
				observedGeneration: 1,
				replicas: 2,
				readyReplicas: 2,
				availableReplicas: 2,
				updatedReplicas: 2,
			},
		};
		let patches = 0,
			loseReply = true;
		try {
			await queue.isReady();
			await Container.get(ProjectPoolSettingsRepository).setDefaultPool(project.id, pool);
			global.executions.mode = 'queue';
			global.queue.workerPool.enabled = true;
			vi.spyOn(Container.get(LicenseState), 'isWorkerPoolsLicensed').mockReturnValue(true);
			process.env.F06_TEST_TOKEN = 'test-kube-token-'.repeat(4);
			process.env.NRJ8N_F06_KUBERNETES = JSON.stringify({
				apiBase: 'https://kubernetes.example.test',
				tokenEnv: 'F06_TEST_TOKEN',
				bindings: [binding],
			});
			vi.spyOn(Container.get(ScalingService), 'getOrCreateQueue').mockImplementation(
				async (name) => {
					if (name !== queueName) throw Error('Unexpected queue.');
					return queue;
				},
			);
			const payload = (projectId: string) => ({
				projectId,
				workflowId: randomUUID(),
				executionId: randomUUID(),
				loadStaticData: false,
			});
			await Promise.all(
				Array.from({ length: 6 }, async () => await queue.add(payload(project.id))),
			);
			const counts = await queue.getJobCounts();
			expect(counts.waiting).toBe(6);
			vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
				const uri = new URL(
					typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
				);
				expect(uri.href).toBe(
					'https://kubernetes.example.test/apis/apps/v1/namespaces/nrj8n-tests/deployments/workers',
				);
				expect(new Headers(init?.headers).get('Authorization')).toBe(
					'Bearer ' + process.env.F06_TEST_TOKEN,
				);
				expect(init?.redirect).toBe('error');
				if (init?.method === 'GET')
					return await Promise.resolve(new Response(JSON.stringify(kube)));
				if (init?.method !== 'PATCH' || typeof init.body !== 'string')
					throw Error('Unexpected Kubernetes API request.');
				expect(new Headers(init.headers).get('Content-Type')).toBe('application/json-patch+json');
				const ops = JSON.parse(init.body) as Array<{ op: string; path: string; value: unknown }>;
				expect(ops.slice(0, 4)).toEqual([
					{ op: 'test', path: '/metadata/resourceVersion', value: kube.metadata.resourceVersion },
					{ op: 'test', path: '/metadata/uid', value: kube.metadata.uid },
					{ op: 'test', path: '/metadata/generation', value: kube.metadata.generation },
					{ op: 'test', path: '/spec/replicas', value: 2 },
				]);
				expect(ops[4].path).toBe('/metadata/annotations');
				expect(ops[5]).toEqual({ op: 'replace', path: '/spec/replicas', value: 4 });
				kube.metadata.annotations = ops[4].value as Record<string, string>;
				kube.spec.replicas = 4;
				kube.metadata.generation++;
				kube.metadata.resourceVersion = '2';
				patches++;
				if (loseReply) {
					loseReply = false;
					throw Error('Lost reply after durable deployment mutation.');
				}
				return new Response(JSON.stringify(kube));
			});
			const root = '/api/v2/nrj8n/queue-mode-worker-autoscaling/' + project.id,
				a = server.authAgentFor(owner, { noRest: true }),
				w = server.authAgentFor(worker, { noRest: true }),
				stranger = server.authAgentFor(other, { noRest: true });
			expect(
				(await stranger.post(root).set('Idempotency-Key', 'wrong-actor').send({ queueName }))
					.status,
			).toBe(403);
			await expect(
				Container.get(PoolConfigService).setProjectPoolSettings(foreign.id, { defaultPool: pool }),
			).rejects.toThrow('dedicated worker pool');
			expect(
				await Container.get(ProjectPoolSettingsRepository).getDefaultPool(foreign.id),
			).not.toBe(pool);
			expect((await a.get(root)).body.data.items).toEqual([{ queueName, policy: null }]);
			expect((await stranger.get(root)).body.data.items).toEqual([]);
			const created = await a
				.post(root)
				.set('Idempotency-Key', 'policy')
				.send({ queueName, minWorkers: 1, maxWorkers: 8, targetJobsPerWorker: 1, scaleUpStep: 2 });
			expect(created.status, JSON.stringify(created.body)).toBe(200);
			const id = created.body.data.result.id as string;
			expect((await a.get(root)).body.data.items).toMatchObject([
				{ queueName, policy: { id, version: 1 } },
			]);
			expect((await a.get(root + '/' + id)).body.data).toMatchObject({
				queueName,
				version: 1,
				status: 'active',
			});
			expect((await stranger.get(root + '/' + id)).status).toBe(403);
			// A foreign job in the physical queue forces an honest held decision;
			// no private foreign job data and no Kubernetes mutation are returned.
			const foreignJob = await queue.add(payload(foreign.id));
			const held = await a
				.post(root + '/' + id + '/reconcile')
				.set('Idempotency-Key', 'foreign')
				.send({ version: 1 });
			expect(held.body.data.result).toMatchObject({
				reason: 'provider_unavailable',
				intentId: null,
				version: 2,
			});
			expect(patches).toBe(0);
			await foreignJob.remove();
			const planned = await a
				.post(root + '/' + id + '/reconcile')
				.set('Idempotency-Key', 'scale')
				.send({ version: 2 });
			expect(planned.status, JSON.stringify(planned.body)).toBe(200);
			expect(planned.body.data.result).toMatchObject({ reason: 'scale_up', version: 3 });
			const intentId = planned.body.data.result.intentId as string,
				dispatch = root + '/intents/' + intentId + '/dispatch';
			expect((await a.post(dispatch).send({})).status).toBe(403);
			expect(patches).toBe(0);
			expect((await w.post(dispatch).send({})).status).toBe(503);
			expect(patches).toBe(1);
			const prefix = Container.get(DatabaseConfig).tablePrefix,
				table = '"' + (prefix + 'nrj8n_scale_intents_f06').replaceAll('"', '""') + '"';
			await source.query(
				'UPDATE ' +
					table +
					" SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND id=$2",
				[project.id, intentId],
			);
			const recovered = await w.post(dispatch).send({});
			expect(recovered.status, JSON.stringify(recovered.body)).toBe(200);
			expect(recovered.body.data).toMatchObject({ status: 'applied', intentId });
			expect(patches).toBe(1);
			const evidence = (await source.query(
				'SELECT provider_receipt,receipt_digest FROM ' + table + ' WHERE tenant_id=$1 AND id=$2',
				[project.id, intentId],
			)) as unknown[];
			expect(evidence).toMatchObject([
				{
					provider_receipt: {
						operationId: intentId,
						tenantId: project.id,
						queueName,
						desiredWorkers: 4,
						providerEvidence: {
							deploymentUid: binding.deploymentUid,
							generation: 2,
							resourceVersion: '2',
						},
					},
					receipt_digest: expect.stringMatching(/^[a-f0-9]{64}$/),
				},
			]);
			const snapshot = await a.get(root + '/' + id);
			expect(snapshot.body.data).toMatchObject({
				status: 'active',
				version: 4,
				intent: { status: 'applied', expectedWorkers: 2, desiredWorkers: 4 },
			});
			// The applied intent means desired scale persisted; ready pod count remains two.
			expect(kube.status.readyReplicas).toBe(2);
			const tamper = '"' + (prefix + 'nrj8n_core_f06_state_f06').replaceAll('"', '""') + '"';
			await source.query(
				'UPDATE ' +
					tamper +
					" SET payload_json=jsonb_set(payload_json,'{minWorkers}','2') WHERE tenant_id=$1 AND id=$2",
				[project.id, id],
			);
			expect((await a.get(root + '/' + id)).status).toBe(409);
		} finally {
			vi.restoreAllMocks();
			global.executions.mode = oldMode;
			global.queue.workerPool.enabled = oldEnabled;
			for (const name of envs) {
				const value = oldEnv.get(name);
				if (value === undefined) delete process.env[name];
				else process.env[name] = value;
			}
			try {
				await queue.empty();
			} finally {
				await queue.close();
			}
		}
	}, 90000);
});
