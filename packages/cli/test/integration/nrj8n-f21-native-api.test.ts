import { createTeamProject, createWorkflow, testDb } from '@n8n/backend-test-utils';
import { RedisClientService } from '@n8n/backend-services';
import { GlobalConfig } from '@n8n/config';
import { DataSource, ProjectRelation, WorkflowRepository } from '@n8n/db';
import { Container } from '@n8n/di';
import { EdgeCacheRuntime, edgeDigest } from 'n8n-core';
import { randomBytes } from 'node:crypto';
import { vi } from 'vitest';
import { NativeEdgeRedisBackend } from '@/services/nrj8n-edge-redis-backend';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-edge-cache'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project', 'WorkflowEntity']));
afterEach(() => vi.unstubAllEnvs());
describe('F21 mounted native safe workflow caching and streaming', () => {
	it('reads authorized real workflow topology, invalidates revisions, streams bounded chunks and denies revoked scope', async () => {
		const owner = await createOwner(),
			other = await createMember(),
			project = await createTeamProject(undefined, owner),
			foreignProject = await createTeamProject(undefined, other);
		const path = '/api/v2/nrj8n/edge-caching-streaming-latency-optimization/' + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const create = async (key: string, routeRef: string) =>
			await actor
				.post(path)
				.set('Idempotency-Key', key)
				.send({
					schemaVersion: 1,
					policy: {
						workspaceId: project.id,
						routeRef,
						cacheBackend: 'adaptive-lru',
						ttlSeconds: 60,
						streamingEnabled: true,
					},
				});
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await create('sqlite', 'workflow-overview')).status).toBe(503);
			return;
		}
		vi.stubEnv('NRJ8N_F21_CACHE_KEY', randomBytes(32).toString('hex'));
		vi.stubEnv('NRJ8N_F21_REMOTE_CACHE', 'false');
		const nodes = Array.from({ length: 40 }, (_, i) => ({
			id: 'fixture-' + i,
			name: 'private-node-' + i,
			type: 'n8n-nodes-base.noOp',
			typeVersion: 1,
			position: [i * 20, 100] as [number, number],
			parameters: { secret: 'PRIVATE_FIXTURE_VALUE' },
			credentials: { api: { id: 'private-credential', name: 'PRIVATE_FIXTURE_CREDENTIAL' } },
		}));
		const workflow = await createWorkflow({ name: 'edge fixture', nodes }, project),
			foreign = await createWorkflow({ name: 'foreign fixture' }, foreignProject);
		vi.stubEnv(
			'NRJ8N_F21_BENCHMARK_FIXTURES',
			JSON.stringify([{ tenantId: project.id, workflowId: workflow.id }]),
		);
		expect((await create('invalid', 'https://evil.example')).status).toBe(403);
		const registered = await create('overview', 'workflow-overview');
		expect(registered.status).toBe(201);
		const id = String(registered.body.data.id);
		expect((await create('overview', 'workflow-overview')).body.data.id).toBe(id);
		expect((await stranger.get(path + '/' + id)).status).toBe(403);
		const read = async (policyId: string, requestRef: string) =>
			await actor.post(path + '/' + policyId + '/execute').send({ schemaVersion: 1, requestRef });
		expect((await read(id, foreign.id)).status).toBe(403);
		const first = await read(id, workflow.id);
		expect(first.body.data).toMatchObject({
			source: 'origin',
			value: { workflowId: workflow.id, name: 'edge fixture', nodeCount: 40 },
		});
		expect(JSON.stringify(first.body)).not.toContain('PRIVATE_FIXTURE');
		expect((await read(id, workflow.id)).body.data.source).toBe('local');
		const repo = Container.get(WorkflowRepository);
		await repo.update(workflow.id, { name: 'edge changed' });
		const refreshed = await read(id, workflow.id);
		expect(refreshed.body.data).toMatchObject({
			source: 'origin',
			value: { name: 'edge changed' },
		});
		const streamPolicy = await create('stream', 'workflow-node-index'),
			sid = String(streamPolicy.body.data.id);
		const result = await actor.get(path + '/' + sid + '/stream').query({ requestRef: workflow.id });
		expect(result.status).toBe(200);
		expect(result.headers['content-type']).toContain('text/event-stream');
		expect(result.headers['cache-control']).toBe('no-store');
		expect(result.text.match(/event: data/g)).toHaveLength(3);
		expect(result.text.match(/event: done/g)).toHaveLength(1);
		expect(result.text).toContain('"kind":"nodes"');
		expect(result.text).not.toContain('PRIVATE_FIXTURE');
		expect(result.text).not.toContain('private-node');
		const report = await actor
			.post(path + '/' + id + '/benchmark')
			.set('Idempotency-Key', 'bench')
			.send({ schemaVersion: 1, requestRef: workflow.id, samples: 20 });
		expect(report.status).toBe(200);
		expect(report.body.data).toMatchObject({
			sampleCount: 20,
			measurementKind: 'authorized_fixture',
		});
		expect(typeof report.body.data.baselineP95).toBe('number');
		expect(typeof report.body.data.optimizedP95).toBe('number');
		expect(
			(
				await actor
					.patch(path + '/' + id)
					.set('Idempotency-Key', 'bypass')
					.send({ schemaVersion: 1, policy: { version: 1, status: 'bypassed' } })
			).body.data.version,
		).toBe(2);
		expect((await read(id, workflow.id)).body.data.source).toBe('origin');
		expect((await read(id, workflow.id)).body.data.source).toBe('origin');
		await Container.get(DataSource).manager.delete(ProjectRelation, {
			projectId: project.id,
			userId: owner.id,
		});
		expect((await read(id, workflow.id)).status).toBe(403);
	}, 90000);
	it('keeps optional Redis failure isolated from mandatory queue Redis health', async () => {
		const config = Container.get(GlobalConfig),
			settings = config.queue.bull.redis,
			previous = { host: settings.host, port: settings.port, clusterNodes: settings.clusterNodes };
		settings.host = '127.0.0.1';
		settings.port = 1;
		settings.clusterNodes = '';
		const backend = NativeEdgeRedisBackend.fromHost(Container.get(RedisClientService), config);
		try {
			const runtime = new EdgeCacheRuntime(randomBytes(32), backend),
				key = edgeDigest(['optional-outage']);
			const result = await runtime.read(key, async () => await Promise.resolve({ safe: true }), {
				ttlMs: 2000,
				authExpiresAt: Date.now() + 5000,
				cacheable: true,
				useRemote: true,
			});
			expect(result).toMatchObject({
				source: 'origin',
				remoteDegraded: true,
				value: { safe: true },
			});
			expect(
				(
					await runtime.read(key, async () => await Promise.resolve({ safe: false }), {
						ttlMs: 2000,
						authExpiresAt: Date.now() + 5000,
						cacheable: true,
						useRemote: true,
					})
				).source,
			).toBe('local');
		} finally {
			backend.close();
			settings.host = previous.host;
			settings.port = previous.port;
			settings.clusterNodes = previous.clusterNodes;
		}
	});
});
