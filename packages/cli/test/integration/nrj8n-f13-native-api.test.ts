import {
	createTeamProject,
	createActiveWorkflow,
	createWorkflow,
	linkUserToProject,
	testDb,
} from '@n8n/backend-test-utils';
import { DataSource, ExecutionRepository } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import type { IWorkflowExecuteAdditionalData } from 'n8n-workflow';
import { vi } from 'vitest';

import { Nrj8nCloudEventsBridgeHost } from '@/services/nrj8n-cloudevents-bridge-host';
import * as WorkflowExecuteAdditionalData from '@/workflow-execute-additional-data';
import { WorkflowExecutionService } from '@/workflows/workflow-execution.service';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-cloudevents-bridge'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(
	async () => await testDb.truncate(['ExecutionEntity', 'WorkflowEntity', 'User', 'Project']),
);
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
function canonical(value: unknown): string {
	if (value === null || typeof value !== 'object') return JSON.stringify(value);
	if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
	const record = value as Record<string, unknown>;
	return (
		'{' +
		Object.keys(record)
			.sort()
			.map((k) => JSON.stringify(k) + ':' + canonical(record[k]))
			.join(',') +
		'}'
	);
}
const digest = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');

describe('F13 native signed ingress and durable native execution handoff', () => {
	test('project ACL, exact source, stable native dedup, lost response, pause and exhausted DLQ', async () => {
		const owner = await createOwner(),
			[worker, other] = await Promise.all([createMember(), createMember()]);
		const project = await createTeamProject(undefined, owner),
			foreign = await createTeamProject(undefined, owner);
		await linkUserToProject(worker, project, 'project:admin');
		await linkUserToProject(other, project, 'project:admin');
		const node = {
			id: 'bridge-trigger',
			name: 'Bridge Trigger',
			type: 'n8n-nodes-base.executeWorkflowTrigger',
			typeVersion: 1,
			position: [0, 0] as [number, number],
			parameters: {},
		};
		const workflow = await createActiveWorkflow(
				{ nodes: [node], connections: {}, settings: {} },
				project,
			),
			outside = await createWorkflow({}, foreign);
		const root = '/api/v2/nrj8n/r03-cloudevents-durable-workflow-bridge/',
			path = root + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const rule = {
			sourceEventType: 'workflow.completed',
			targetWorkflowId: workflow.id,
			filterExpression: '{"path":"status","equals":"complete"}',
		};
		const create = async (key: string, value: unknown = rule) =>
			await actor.post(path).set('Idempotency-Key', key).send({ schemaVersion: 1, rule: value });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await create('sqlite')).status).toBe(503);
			return;
		}
		const key = generateKeyPairSync('ed25519'),
			url = 'https://f02.example.test/events';
		vi.stubEnv('NRJ8N_F13_TOKEN_TEST', 'fixture-bridge-source-token');
		const versionId = workflow.versionId;
		vi.stubEnv(
			'NRJ8N_F13_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{
						tenantId: project.id,
						workerActorId: worker.id,
						source: {
							url,
							tokenEnv: 'NRJ8N_F13_TOKEN_TEST',
							publicKeyPem: key.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
						},
						targets: [
							{
								workflowId: workflow.id,
								versionId,
								nodeId: node.id,
								eventTypes: [rule.sourceEventType],
								eventSources: ['/broker'],
							},
						],
						grants: [{ actorId: owner.id, workflowIds: [workflow.id] }],
					},
				],
			}),
		);
		let invalidSignature = false;
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (target, init) => {
			expect(
				new URL(
					typeof target === 'string' ? target : target instanceof URL ? target.href : target.url,
				).href,
			).toBe(url);
			expect(init?.redirect).toBe('error');
			expect(new Headers(init?.headers).get('Authorization')).toBe(
				'Bearer fixture-bridge-source-token',
			);
			if (typeof init?.body !== 'string') throw Error('Missing request.');
			const msg = JSON.parse(init.body) as {
				contract: string;
				schemaVersion: number;
				principal: { tenantId: string; actorId: string };
				operationId: string;
				purpose: string;
				nonce: string;
				request: { workflowId: string; eventType: string; eventRef: string };
			};
			expect(msg.contract).toBe('contracts.workflow.cloudevents.v1');
			expect(msg.principal).toEqual({ tenantId: project.id, actorId: owner.id });
			const ref = msg.request.eventRef;
			const event = {
				specversion: '1.0',
				id: ref,
				source: '/broker',
				type: rule.sourceEventType,
				tenantid: ref === 'foreign' ? foreign.id : project.id,
				data: { status: ref === 'unmatched' ? 'pending' : 'complete' },
			};
			const body = {
				contract: msg.contract,
				schemaVersion: 1,
				tenantId: project.id,
				actorId: owner.id,
				purpose: msg.purpose,
				operationId: msg.operationId,
				nonce: msg.nonce,
				requestDigest: digest(msg.request),
				expiresAtMs: Date.now() + 60000,
				result: { eventRef: ref, event },
			};
			return new Response(
				JSON.stringify({
					body,
					signatureHex: invalidSignature
						? '0'.repeat(128)
						: sign(
								null,
								Buffer.from(canonical(['nrj8n-f13-source-v1', body])),
								key.privateKey,
							).toString('hex'),
				}),
			);
		});
		vi.spyOn(WorkflowExecuteAdditionalData, 'getBase').mockResolvedValue({
			userId: owner.id,
		} as IWorkflowExecuteAdditionalData);
		const executions = Container.get(ExecutionRepository);
		let launches = 0,
			failBeforeStart = false,
			lose = true;
		vi.spyOn(Container.get(WorkflowExecutionService), 'runWorkflow').mockImplementation(
			async (wf, n, data, additional, mode, _response, deduplicationKey) => {
				expect(wf.id).toBe(workflow.id);
				expect(n.id).toBe(node.id);
				expect(additional.userId).toBe(owner.id);
				expect(mode).toBe('trigger');
				expect(deduplicationKey).toMatch(/^nrj8n-f13:[a-f0-9]{64}$/);
				expect(data[0][0].json).toMatchObject({
					cloudEvent: { tenantid: project.id, source: '/broker', data: { status: 'complete' } },
				});
				if (failBeforeStart) throw Error('Fixture refused before durable start.');
				launches++;
				const execution = await executions.save({
					workflowId: workflow.id,
					finished: false,
					mode: 'trigger',
					status: 'new',
					createdAt: new Date(),
					startedAt: null,
					stoppedAt: null,
					waitTill: null,
					deduplicationKey,
				});
				if (lose) {
					lose = false;
					throw Error('Fixture response lost after native row creation.');
				}
				return execution.id;
			},
		);
		expect((await create('foreign-rule', { ...rule, targetWorkflowId: outside.id })).status).toBe(
			403,
		);
		const created = await create('rule');
		expect(created.status).toBe(201);
		const id = String(created.body.data.ruleId);
		expect((await create('rule')).status).toBe(200);
		expect((await stranger.get(path + '/' + id)).status).toBe(403);
		const ingress = async (ref: string, ruleId = id) =>
			await actor.post(path + '/' + ruleId + '/events').send({ schemaVersion: 1, eventRef: ref });
		expect(
			(
				await actor
					.post(path + '/' + id + '/events')
					.send({ schemaVersion: 1, event: { specversion: '1.0' } })
			).status,
		).toBe(400);
		expect((await ingress('foreign')).status).toBe(503);
		invalidSignature = true;
		expect((await ingress('forged')).status).toBe(503);
		invalidSignature = false;
		expect((await ingress('unmatched')).body.data.matched).toBe(false);
		expect((await ingress('one')).status).toBe(202);
		expect((await ingress('one')).status).toBe(200);
		const host = Container.get(Nrj8nCloudEventsBridgeHost),
			principal = { tenantId: project.id, actorId: worker.id };
		expect(await host.dispatchConfigured({ tenantId: project.id, actorId: other.id })).toEqual([]);
		const delivered = await host.dispatchConfigured(principal);
		expect(delivered).toMatchObject([
			{ ruleId: id, status: 'accepted', reason: 'native-handoff-recorded' },
		]);
		expect(launches).toBe(1);
		expect(await host.dispatchConfigured(principal)).toEqual([]);
		const receipts = (await actor.get(path + '/' + id + '/receipts')).body.data.items as Array<{
			executionId: string;
			status: string;
		}>;
		expect(receipts).toMatchObject([{ status: 'accepted' }]);
		expect((await executions.findOneBy({ id: receipts[0].executionId }))?.workflowId).toBe(
			workflow.id,
		);
		expect((await actor.get(path + '/' + id)).body.data).toMatchObject({
			dispatchedCount: 1,
			degradedFallbackUsed: false,
			version: 2,
		});
		expect((await ingress('pending-before-pause')).status).toBe(202);
		expect(
			(
				await actor
					.patch(path + '/' + id)
					.set('Idempotency-Key', 'pause')
					.send({ schemaVersion: 1, change: { version: 2, status: 'paused' } })
			).status,
		).toBe(200);
		expect(await host.dispatchConfigured(principal)).toMatchObject([
			{ ruleId: id, status: 'cancelled' },
		]);
		expect(launches).toBe(1);
		const dlq = await create('dlq-rule', { ...rule, maxRetries: 0 }),
			dlqId = String(dlq.body.data.ruleId);
		expect((await ingress('will-fail', dlqId)).status).toBe(202);
		failBeforeStart = true;
		expect(await host.dispatchConfigured(principal)).toMatchObject([
			{ ruleId: dlqId, status: 'dead_letter', executionId: null },
		]);
		expect((await actor.get(path + '/' + dlqId + '/receipts')).body.data.items).toMatchObject([
			{ status: 'dead_letter', attempts: 1, executionId: null },
		]);
		expect(launches).toBe(1);
	}, 90000);
});
