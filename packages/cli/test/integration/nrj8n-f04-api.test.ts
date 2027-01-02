import { createTeamProject, linkUserToProject, testDb } from '@n8n/backend-test-utils';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { vi } from 'vitest';

import { Nrj8nAgentHost } from '@/services/nrj8n-agent-host';
import { createOwner, createMember } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-agent'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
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

describe('F04 native agent orchestration with signed R38 and read-only MCP transport', () => {
	it('mounts versioned routes, persists encrypted work, denies IDOR, verifies transport and falls back honestly', async () => {
		const [owner, worker, other] = await Promise.all([
			createOwner(),
			createMember(),
			createMember(),
		]);
		const [project, foreign] = await Promise.all([
			createTeamProject(undefined, owner),
			createTeamProject(undefined, owner),
		]);
		await linkUserToProject(worker, project, 'project:admin');
		await linkUserToProject(other, project, 'project:admin');
		const root = '/api/v2/nrj8n/langchain-mcp-agent-orchestration/',
			path = root + project.id;
		const actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const input = {
			agentName: 'grounded',
			prompt: 'city: Delhi, private-marker: secret-fixture',
			outputSchemaKeys: ['city'],
			allowedTools: ['lookup'],
			modelRoute: 'r38-primary',
			maxIterations: 3,
		};
		const create = async (key: string, run: unknown = input) =>
			await actor.post(path).set('Idempotency-Key', key).send({ schemaVersion: 1, run });
		expect((await server.restlessAgent.get(path)).status).toBe(401);
		expect((await actor.get(path).set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await create('sqlite')).status).toBe(503);
			return;
		}
		const model = generateKeyPairSync('ed25519'),
			tool = generateKeyPairSync('ed25519');
		const keyPem = (key: typeof model.publicKey) =>
			key.export({ type: 'spki', format: 'pem' }).toString();
		const route = {
			url: 'https://r38.example.test/inference',
			tokenEnv: 'F04_MODEL_TOKEN',
			publicKeyPem: keyPem(model.publicKey),
		};
		const allowedTool = {
			url: 'https://mcp.example.test/read',
			tokenEnv: 'F04_TOOL_TOKEN',
			publicKeyPem: keyPem(tool.publicKey),
			name: 'lookup',
			readOnly: true,
			argKeys: ['city'],
		};
		const grants = [
			{ actorId: owner.id, routes: ['r38-primary', 'local-heuristic'], tools: ['lookup'] },
			{ actorId: other.id, routes: ['r38-primary', 'local-heuristic'], tools: ['lookup'] },
		];
		vi.stubEnv('F04_ENCRYPTION_A', 'ab'.repeat(32));
		vi.stubEnv('F04_ENCRYPTION_B', 'cd'.repeat(32));
		vi.stubEnv('F04_MODEL_TOKEN', 'fixture-model-token');
		vi.stubEnv('F04_TOOL_TOKEN', 'fixture-tool-token');
		vi.stubEnv(
			'NRJ8N_F04_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{
						tenantId: project.id,
						encryptionKeyEnv: 'F04_ENCRYPTION_A',
						workerActorId: worker.id,
						grants,
						r38: route,
						tools: [allowedTool],
					},
					{
						tenantId: foreign.id,
						encryptionKeyEnv: 'F04_ENCRYPTION_B',
						workerActorId: owner.id,
						grants: [grants[0]],
						r38: route,
						tools: [allowedTool],
					},
				],
			}),
		);
		let modelCalls = 0,
			toolCalls = 0,
			invalidSignature = false;
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			const target = new URL(
					typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
				),
				headers = new Headers(init?.headers);
			expect(init?.redirect).toBe('error');
			expect(init?.method).toBe('POST');
			if (typeof init?.body !== 'string') throw Error('Expected provider request.');
			const request = JSON.parse(init.body) as {
				contract: string;
				schemaVersion: number;
				principal: { tenantId: string; actorId: string };
				operationId: string;
				purpose: string;
				request: {
					prompt?: string;
					observations?: unknown[];
					tool?: string;
					args?: unknown;
					keys?: string[];
				};
			};
			expect(request.contract).toBe('contracts.workflow.cloudevents.v1');
			expect(request.schemaVersion).toBe(1);
			expect(request.principal).toEqual({ tenantId: project.id, actorId: owner.id });
			expect(headers.get('Idempotency-Key')).toBe(request.operationId + ':' + request.purpose);
			let result: unknown;
			if (target.href === route.url) {
				modelCalls++;
				expect(headers.get('Authorization')).toBe('Bearer fixture-model-token');
				expect(request.request.keys).toEqual(['city']);
				expect(request.request.prompt).toBe(input.prompt);
				result = request.request.observations?.length
					? { kind: 'result', fields: { city: 'Delhi' }, confidence: 0.91 }
					: { kind: 'tool', tool: 'lookup', args: { city: 'Delhi' } };
			} else {
				expect(target.href).toBe(allowedTool.url);
				toolCalls++;
				expect(headers.get('Authorization')).toBe('Bearer fixture-tool-token');
				expect(request.request).toEqual({ tool: 'lookup', args: { city: 'Delhi' } });
				result = { found: true };
			}
			const body = {
				contract: 'contracts.workflow.cloudevents.v1',
				schemaVersion: 1,
				tenantId: project.id,
				actorId: owner.id,
				purpose: request.purpose,
				operationId: request.operationId,
				requestDigest: digest(request.request),
				expiresAtMs: Date.now() + 60000,
				readOnly: request.purpose === 'read-tool',
				result,
			};
			const signing = target.href === route.url ? model.privateKey : tool.privateKey;
			const signatureHex = invalidSignature
				? '0'.repeat(128)
				: sign(null, Buffer.from(canonical(['nrj8n-f04-native-v1', body])), signing).toString(
						'hex',
					);
			return new Response(JSON.stringify({ body, signatureHex }));
		});
		try {
			expect((await create('bad', { ...input, allowedTools: ['unapproved'] })).status).toBe(403);
			const first = await Promise.all([create('one'), create('one'), create('one')]);
			expect(first.map((r) => r.status).sort()).toEqual([200, 200, 202]);
			const id = String(first[0].body.data.runId);
			expect(new Set(first.map((r) => r.body.data.runId)).size).toBe(1);
			expect((await create('one', { ...input, prompt: 'city: changed' })).status).toBe(409);
			const before = await actor.get(path + '/' + id);
			expect(before.status).toBe(200);
			expect(before.body.data).toMatchObject({ status: 'queued', version: 1, extraction: null });
			expect(JSON.stringify(before.body)).not.toContain('secret-fixture');
			expect((await stranger.get(path + '/' + id)).status).toBe(404);
			expect((await stranger.get(path)).body.data.items).toEqual([]);
			expect((await actor.get(root + foreign.id + '/' + id)).status).toBe(404);
			const host = Container.get(Nrj8nAgentHost),
				principal = { tenantId: project.id, actorId: worker.id };
			expect(await host.dispatchConfigured({ tenantId: project.id, actorId: other.id })).toEqual(
				[],
			);
			expect(await host.dispatchConfigured(principal)).toMatchObject([
				{ result: { runId: id, status: 'completed', version: 2 } },
			]);
			expect(modelCalls).toBe(2);
			expect(toolCalls).toBe(1);
			const result = await actor.get(path + '/' + id);
			expect(result.body.data).toMatchObject({
				status: 'completed',
				effectiveModelRoute: 'r38-primary',
				exactEvidenceCoverage: 1,
				extraction: { fields: { city: 'Delhi' } },
				toolTrace: [{ tool: 'lookup', outcome: 'completed' }],
			});
			expect(JSON.stringify(result.body)).not.toContain('secret-fixture');
			expect((await actor.get(path + '/' + id + '/progress')).text).toContain('completed');
			expect(await host.dispatchConfigured(principal)).toEqual([]);
			expect(modelCalls).toBe(2);
			invalidSignature = true;
			const fallback = await create('bad-signature'),
				fallbackId = String(fallback.body.data.runId);
			await host.dispatchConfigured(principal);
			expect((await actor.get(path + '/' + fallbackId)).body.data).toMatchObject({
				status: 'completed',
				effectiveModelRoute: 'local-heuristic',
				degradedFallbackUsed: true,
				extraction: { fields: { city: 'Delhi' } },
			});
			expect(toolCalls).toBe(1);
			const queued = await create('cancel'),
				cancelId = String(queued.body.data.runId);
			const cancel = await actor
				.patch(path + '/' + cancelId)
				.set('Idempotency-Key', 'cancel-key')
				.send({ schemaVersion: 1, change: { version: 1, status: 'cancelled' } });
			expect(cancel.status).toBe(200);
			expect(cancel.body.data.status).toBe('cancelled');
			const previousCalls = modelCalls;
			await host.dispatchConfigured(principal);
			expect(modelCalls).toBe(previousCalls);
			expect((await actor.get(path + '/' + cancelId)).body.data.status).toBe('cancelled');
		} finally {
			vi.restoreAllMocks();
			vi.unstubAllEnvs();
		}
	}, 90000);
});
