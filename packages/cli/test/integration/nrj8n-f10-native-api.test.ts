import {
	createTeamProject,
	createWorkflow,
	linkUserToProject,
	testDb,
} from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { vi } from 'vitest';

import { Nrj8nAiRouterHost } from '@/services/nrj8n-ai-router-host';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-ai-router'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['WorkflowEntity', 'User', 'Project']));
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
const digest = (value: unknown) => createHash('sha256').update(canonical(value)).digest('hex');

describe('F10 native DLP and R38 signed authority', () => {
	test('mounted routes, creator ownership, raw input stays local, spend bounds and sanitized output', async () => {
		const owner = await createOwner(),
			[worker, stranger] = await Promise.all([createMember(), createMember()]);
		const project = await createTeamProject(undefined, owner),
			foreign = await createTeamProject(undefined, owner);
		await linkUserToProject(worker, project, 'project:admin');
		await linkUserToProject(stranger, project, 'project:admin');
		const workflow = await createWorkflow({}, project),
			outside = await createWorkflow({}, foreign);
		const root = '/api/v2/nrj8n/r38-unified-ai-router-dlp-guardrails/',
			path = root + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			other = server.authAgentFor(stranger, { noRest: true });
		const route = {
			workflowId: workflow.id,
			tier: 'balanced',
			prompt: 'private-original-prompt',
			maxCostMicros: 5000,
			maxLatencyMs: 5000,
			maxOutputTokens: 100,
		};
		const create = async (key: string, input: unknown = route) =>
			await actor.post(path).set('Idempotency-Key', key).send({ schemaVersion: 1, route: input });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await create('sqlite')).status).toBe(503);
			return;
		}
		const dlpKey = generateKeyPairSync('ed25519'),
			r38Key = generateKeyPairSync('ed25519');
		const pem = (key: typeof dlpKey.publicKey) =>
			key.export({ type: 'spki', format: 'pem' }).toString();
		const dlpUrl = 'https://127.0.0.1:8443/local-dlp',
			r38Url = 'https://r38.example.test/router';
		vi.stubEnv('NRJ8N_F10_REQUEST_TEST', 'ab'.repeat(32));
		vi.stubEnv('NRJ8N_F10_DLP_TEST', 'fixture-local-guard-token');
		vi.stubEnv('NRJ8N_F10_R38_TEST', 'fixture-remote-model-token');
		vi.stubEnv(
			'NRJ8N_F10_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{
						tenantId: project.id,
						workerActorId: worker.id,
						requestKeyEnv: 'NRJ8N_F10_REQUEST_TEST',
						grants: [
							{ actorId: owner.id, workflowIds: [workflow.id] },
							{ actorId: stranger.id, workflowIds: [workflow.id] },
						],
						f56: {
							url: dlpUrl,
							tokenEnv: 'NRJ8N_F10_DLP_TEST',
							publicKeyPem: pem(dlpKey.publicKey),
						},
						r38: {
							url: r38Url,
							tokenEnv: 'NRJ8N_F10_R38_TEST',
							publicKeyPem: pem(r38Key.publicKey),
						},
					},
				],
			}),
		);
		let guardCalls = 0,
			applyCalls = 0,
			invalidSignature = false;
		const safe = new Map<string, Buffer>();
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const target = new URL(
					typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
				),
				headers = new Headers(init?.headers);
			expect(init?.redirect).toBe('error');
			if (typeof init?.body !== 'string') throw Error('Missing request.');
			const message = JSON.parse(init.body) as {
				contract: string;
				schemaVersion: number;
				principal: { tenantId: string; actorId: string };
				operationId: string;
				purpose: string;
				nonce: string;
				request: Record<string, unknown>;
			};
			expect(message.principal.tenantId).toBe(project.id);
			const request = message.request,
				local = target.href === dlpUrl;
			expect(target.href).toBe(local ? dlpUrl : r38Url);
			expect(headers.get('Authorization')).toBe(
				local ? 'Bearer fixture-local-guard-token' : 'Bearer fixture-remote-model-token',
			);
			if (!local) expect(init.body).not.toContain(route.prompt);
			expect(message.contract).toBe(
				local ? 'nrj8n.f56.local-dlp.v1' : 'contracts.ai.router.openai.v1',
			);
			let result: unknown;
			if (message.purpose === 'guard') {
				guardCalls++;
				expect(local).toBe(true);
				const purpose = request.purpose;
				expect(request.text).toBe(purpose === 'input' ? route.prompt : 'private-provider-output');
				const runId = String(purpose) + '-' + message.operationId;
				safe.set(runId, Buffer.from(purpose === 'input' ? 'redacted-input' : 'redacted-output'));
				result = {
					tenantId: project.id,
					workflowId: workflow.id,
					operationId: message.operationId,
					runId,
					purpose,
					destinationType: 'r38_llm',
					status: 'ready',
					policyDigest: 'c'.repeat(64),
					expiresAtMs: Date.now() + 60000,
				};
			} else if (message.purpose === 'read-guard') {
				expect(local).toBe(true);
				const receipt = request.receipt as { runId: string },
					bytes = safe.get(receipt.runId);
				if (!bytes) throw Error('Missing guarded value.');
				result = {
					encoding: 'base64',
					bytes: bytes.toString('base64'),
					sha256: createHash('sha256').update(bytes).digest('hex'),
				};
			} else if (message.purpose === 'quote') {
				result = [
					{
						tenantId: project.id,
						workflowId: workflow.id,
						modelId: 'configured-model',
						quoteId: randomUUID(),
						modelRevisionDigest: 'a'.repeat(64),
						tier: 'balanced',
						execution: 'external',
						costCeilingMicros: 5000,
						maxOutputTokens: 100,
						estimatedLatencyMs: 1000,
						expiresAtMs: Date.now() + 60000,
						policyDigest: 'b'.repeat(64),
					},
				];
			} else if (message.purpose === 'budget') {
				result = { tenantId: project.id, day: request.day, limitMicros: 20000 };
			} else if (message.purpose === 'lookup') {
				result = null;
			} else {
				expect(message.purpose).toBe('apply');
				applyCalls++;
				expect(message.principal.actorId).toBe(worker.id);
				expect(headers.get('Idempotency-Key')).toBe(message.operationId + ':apply');
				expect(request.hardLimits).toBe(true);
				expect(Buffer.from(String(request.sanitizedBytes), 'base64').toString()).toBe(
					'redacted-input',
				);
				const applied = request.request as {
					quote: { quoteId: string; modelRevisionDigest: string };
					maxCostMicros: number;
					maxOutputTokens: number;
				};
				expect(applied.maxCostMicros).toBe(5000);
				expect(applied.maxOutputTokens).toBe(100);
				result = {
					tenantId: project.id,
					workflowId: workflow.id,
					operationId: message.operationId,
					quoteId: applied.quote.quoteId,
					modelRevisionDigest: applied.quote.modelRevisionDigest,
					receiptId: 'receipt-' + message.operationId,
					completed: true,
					billedMicros: 4000,
					elapsedMs: 1000,
					outputTokens: 10,
					outputText: 'private-provider-output',
				};
			}
			const body = {
				contract: message.contract,
				schemaVersion: 1,
				tenantId: project.id,
				actorId: message.principal.actorId,
				operationId: message.operationId,
				purpose: message.purpose,
				nonce: message.nonce,
				requestDigest: digest(request),
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const signatureHex = invalidSignature
				? '0'.repeat(128)
				: sign(
						null,
						Buffer.from(canonical(['nrj8n-f10-wire-v1', body])),
						(local ? dlpKey : r38Key).privateKey,
					).toString('hex');
			return new Response(JSON.stringify({ body, signatureHex }));
		});
		expect((await create('foreign', { ...route, workflowId: outside.id })).status).toBe(403);
		const made = await create('one');
		expect(made.status).toBe(202);
		const id = String(made.body.data.id);
		expect((await create('one')).status).toBe(200);
		expect((await create('one', { ...route, prompt: 'changed' })).status).toBe(409);
		expect(guardCalls).toBe(1);
		expect(applyCalls).toBe(0);
		expect((await other.get(path + '/' + id)).status).toBe(404);
		expect((await other.get(path)).body.data.items).toEqual([]);
		expect((await actor.get(path + '/' + id + '/output')).status).toBe(404);
		const host = Container.get(Nrj8nAiRouterHost);
		expect(await host.dispatchConfigured({ tenantId: project.id, actorId: stranger.id })).toEqual(
			[],
		);
		expect(
			await host.dispatchConfigured({ tenantId: project.id, actorId: worker.id }),
		).toMatchObject([{ id, status: 'completed', receipt: { billedMicros: 4000 } }]);
		expect(applyCalls).toBe(1);
		expect(guardCalls).toBe(2);
		expect((await actor.get(path + '/' + id + '/output')).body.data).toMatchObject({
			guardedOutput: 'redacted-output',
		});
		expect(JSON.stringify((await actor.get(path + '/' + id)).body)).not.toContain(
			'private-provider-output',
		);
		expect((await actor.get(path + '/' + id + '/progress')).text).toContain('completed');
		expect(await host.dispatchConfigured({ tenantId: project.id, actorId: worker.id })).toEqual([]);
		invalidSignature = true;
		const blocked = await create('invalid-signed-guard');
		expect(blocked.body.data.status).toBe('blocked_dlp');
		expect(applyCalls).toBe(1);
	}, 90000);
});
