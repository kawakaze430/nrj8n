import { createTeamProject, linkUserToProject, testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import {
	mcpContractDigest,
	toolReceiptSigningBytes,
	type InvocationRequest,
	type ToolReceipt,
} from 'n8n-core';
import { vi } from 'vitest';

import { Nrj8nMcpContractHost } from '@/services/nrj8n-mcp-contract-host';
import { createMember, createOwner } from './shared/db/users';
import { setupTestServer } from './shared/utils';

const server = setupTestServer({
	endpointGroups: ['nrj8n-mcp-contract'],
	enabledFeatures: ['feat:advancedPermissions', 'feat:projectRole:admin'],
	quotas: { 'quota:maxTeamProjects': -1 },
});
beforeEach(async () => await testDb.truncate(['User', 'Project']));
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllEnvs();
});
function canonical(value: unknown): string {
	if (value === null || typeof value !== 'object') return JSON.stringify(value);
	if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
	const object = value as Record<string, unknown>;
	return (
		'{' +
		Object.keys(object)
			.sort()
			.map((k) => JSON.stringify(k) + ':' + canonical(object[k]))
			.join(',') +
		'}'
	);
}
const digest = (v: unknown) => createHash('sha256').update(canonical(v)).digest('hex');

describe('F12 mounted typed registry, independent capability and approval', () => {
	test('signed wire, strict schema, no blind invoke, creator output and durable remote revoke', async () => {
		const owner = await createOwner(),
			[worker, other] = await Promise.all([createMember(), createMember()]),
			project = await createTeamProject(undefined, owner);
		await linkUserToProject(worker, project, 'project:admin');
		await linkUserToProject(other, project, 'project:admin');
		const root = '/api/v2/nrj8n/typed-mcp-server-tool-schema-contract/',
			path = root + project.id,
			actor = server.authAgentFor(owner, { noRest: true }),
			stranger = server.authAgentFor(other, { noRest: true });
		const tool = { toolName: 'billing.tool', schemaVersion: '1.0.0' };
		const register = async () =>
			await actor
				.post(path + '/contracts')
				.set('Idempotency-Key', 'register')
				.send({ schemaVersion: 1, contract: tool });
		expect((await server.restlessAgent.get(path + '/contracts')).status).toBe(401);
		expect((await actor.get(path + '/contracts').set('x-actor-id', 'spoof')).status).toBe(403);
		if (Container.get(DataSource).options.type !== 'postgres') {
			expect((await register()).status).toBe(503);
			return;
		}
		const registry = generateKeyPairSync('ed25519'),
			gateway = generateKeyPairSync('ed25519'),
			capabilityKey = generateKeyPairSync('ed25519'),
			approvalKey = generateKeyPairSync('ed25519'),
			receiptKey = generateKeyPairSync('ed25519');
		const pem = (key: typeof registry.publicKey) =>
			key.export({ type: 'spki', format: 'pem' }).toString();
		const providers = [
			{
				url: 'https://mcp-registry.example.test/registry',
				tokenEnv: 'NRJ8N_F12_REG_TEST',
				publicKeyPem: pem(registry.publicKey),
			},
			{
				url: 'https://mcp-gateway.example.test/tools',
				tokenEnv: 'NRJ8N_F12_GATE_TEST',
				publicKeyPem: pem(gateway.publicKey),
			},
			{
				url: 'https://r22.example.test/capability',
				tokenEnv: 'NRJ8N_F12_CAP_TEST',
				publicKeyPem: pem(capabilityKey.publicKey),
			},
			{
				url: 'https://f03.example.test/approval',
				tokenEnv: 'NRJ8N_F12_APR_TEST',
				publicKeyPem: pem(approvalKey.publicKey),
			},
		];
		for (const [i, p] of providers.entries())
			vi.stubEnv(p.tokenEnv, 'fixture-mcp-provider-token-' + i);
		vi.stubEnv(
			'NRJ8N_F12_AUTHORITY',
			JSON.stringify({
				schemaVersion: 1,
				bindings: [
					{
						tenantId: project.id,
						workerActorId: worker.id,
						workerTools: [tool.toolName],
						grants: [
							{
								actorId: owner.id,
								tools: [tool.toolName],
								actions: ['register', 'read', 'invoke', 'revoke'],
							},
							{ actorId: other.id, tools: [tool.toolName], actions: ['read', 'invoke'] },
						],
						registry: providers[0],
						gateway: providers[1],
						capability: providers[2],
						approval: providers[3],
						signers: [
							{
								keyId: 'fixture-signer',
								publicKeyPem: pem(receiptKey.publicKey),
								tools: [tool.toolName],
							},
						],
					},
				],
			}),
		);
		const def = {
			tenantId: project.id,
			...tool,
			description: 'fixture',
			readOnly: false,
			registryRef: 'fixture-registry',
			inputSchema: {
				type: 'object',
				properties: { amount: { type: 'integer', minimum: 1 } },
				required: ['amount'],
				additionalProperties: false,
			},
			outputSchema: {
				type: 'object',
				properties: { ok: { type: 'boolean' } },
				required: ['ok'],
				additionalProperties: false,
			},
		};
		const good = { amount: 10 },
			output = { ok: true };
		let capability = false,
			approval = false,
			unknown = true,
			calls = 0,
			revokes = 0,
			tamperOutput = false;
		const saved = new Map<string, { receipt: ToolReceipt; output: unknown }>();
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
			if (typeof init?.body !== 'string') throw Error('Expected request.');
			const target = new URL(
					typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
				),
				index = providers.findIndex((p) => p.url === target.href);
			expect(index).toBeGreaterThanOrEqual(0);
			expect(init.redirect).toBe('error');
			const headers = new Headers(init.headers);
			expect(headers.get('Authorization')).toBe('Bearer fixture-mcp-provider-token-' + index);
			const msg = JSON.parse(init.body) as {
				contract: string;
				schemaVersion: number;
				principal: { tenantId: string; actorId: string };
				operationId: string;
				purpose: string;
				nonce: string;
				request: Record<string, unknown>;
			};
			expect(msg.principal.tenantId).toBe(project.id);
			expect(msg.contract).toBe(
				index === 2
					? 'contracts.auth.rebac.grpc.v1'
					: index === 3
						? 'contracts.workflow.cloudevents.v1'
						: 'contracts.mcp.gateway.v1',
			);
			const q = msg.request,
				r = q.request as InvocationRequest | undefined;
			let result: unknown;
			if (msg.purpose === 'definition') {
				expect(index).toBe(0);
				result = def;
			} else if (msg.purpose === 'registry-sync' || msg.purpose === 'registry-revoke') {
				expect(index).toBe(0);
				expect(msg.principal.actorId).toBe(worker.id);
				expect(headers.get('Idempotency-Key')).toBe(msg.operationId + ':' + msg.purpose);
				if (msg.purpose === 'registry-revoke') {
					revokes++;
					expect(q.tombstone).toBe(true);
				}
				result = {
					tenantId: project.id,
					...tool,
					contractDigest: q.contractDigest,
					registryRef: def.registryRef,
					receiptId: msg.purpose === 'registry-revoke' ? 'revoked-proof' : 'sync-proof',
					registered: msg.purpose === 'registry-sync',
				};
			} else if (msg.purpose === 'read-input') {
				expect(index).toBe(1);
				result = { inputRef: q.inputRef, input: q.inputRef === 'bad' ? { amount: '10' } : good };
			} else if (msg.purpose === 'capability') {
				expect(index).toBe(2);
				expect(r?.actorId).toBe(owner.id);
				result = {
					authorized: capability,
					capabilityRef: r?.capabilityRef,
					operationId: r?.operationId,
					inputDigest: r?.inputDigest,
				};
			} else if (msg.purpose === 'approval') {
				expect(index).toBe(3);
				result = {
					decision: approval ? 'approved' : 'pending',
					approvalId: r?.approvalId,
					operationId: r?.operationId,
					inputDigest: r?.inputDigest,
				};
			} else if (msg.purpose === 'lookup') {
				expect(index).toBe(1);
				const found = saved.get(msg.operationId);
				result = unknown
					? { state: 'unknown' }
					: found
						? { state: 'found', ...found }
						: { state: 'absent' };
			} else if (msg.purpose === 'idempotency') {
				expect(index).toBe(1);
				result = { stableOperationId: true };
			} else if (msg.purpose === 'invoke') {
				expect(index).toBe(1);
				expect(r?.actorId).toBe(owner.id);
				expect(q.input).toEqual(good);
				expect(q.requireAtomicCapabilityAndApproval).toBe(true);
				expect(q.stableOperationId).toBe(true);
				expect(headers.get('Idempotency-Key')).toBe(msg.operationId + ':invoke');
				if (!r) throw Error('Missing request.');
				calls++;
				const body = {
					tenantId: r.tenantId,
					toolName: r.toolName,
					schemaVersion: r.schemaVersion,
					contractDigest: r.contractDigest,
					invocationId: r.invocationId,
					operationId: r.operationId,
					inputDigest: r.inputDigest,
					outputDigest: mcpContractDigest(output),
					outputRef: 'safe-result',
					receiptId: 'receipt-' + r.operationId,
					keyId: 'fixture-signer',
				};
				const completed = {
					receipt: {
						...body,
						signatureHex: sign(null, toolReceiptSigningBytes(body), receiptKey.privateKey).toString(
							'hex',
						),
					},
					output,
				};
				saved.set(msg.operationId, completed);
				result = completed;
			} else {
				expect(msg.purpose).toBe('read-output');
				expect(index).toBe(1);
				result = { outputRef: 'safe-result', output: tamperOutput ? { ok: false } : output };
			}
			const body = {
				contract: msg.contract,
				schemaVersion: 1,
				tenantId: project.id,
				actorId: msg.principal.actorId,
				operationId: msg.operationId,
				purpose: msg.purpose,
				nonce: msg.nonce,
				requestDigest: digest(q),
				expiresAtMs: Date.now() + 60000,
				result,
			};
			const keys = [registry, gateway, capabilityKey, approvalKey];
			return new Response(
				JSON.stringify({
					body,
					signatureHex: sign(
						null,
						Buffer.from(canonical(['nrj8n-f12-wire-v1', body])),
						keys[index].privateKey,
					).toString('hex'),
				}),
			);
		});
		const pending = await register();
		expect(pending.status).toBe(202);
		const id = String(pending.body.data.contract.id),
			invoke = {
				contractId: id,
				inputRef: 'valid',
				capabilityRef: 'capability',
				approvalId: 'decision',
			};
		const reserve = async (key: string, invocation: unknown = invoke) =>
			await actor
				.post(path + '/invocations')
				.set('Idempotency-Key', key)
				.send({ schemaVersion: 1, invocation });
		expect((await reserve('inactive')).status).toBe(503);
		const host = Container.get(Nrj8nMcpContractHost),
			principal = { tenantId: project.id, actorId: worker.id };
		expect(await host.dispatchConfigured({ tenantId: project.id, actorId: other.id })).toEqual([]);
		expect(await host.dispatchConfigured(principal)).toMatchObject([{ id, status: 'active' }]);
		const list = await actor.get(path + '/contracts');
		expect(list.body.data.items).toMatchObject([
			{ id, inputSchema: def.inputSchema, readOnly: false },
		]);
		expect((await reserve('bad', { ...invoke, inputRef: 'bad' })).status).toBe(400);
		expect((await reserve('cap')).status).toBe(403);
		capability = true;
		expect((await reserve('approval')).status).toBe(403);
		approval = true;
		const made = await reserve('one');
		expect(made.status).toBe(202);
		const invId = String(made.body.data.id);
		expect((await reserve('one')).status).toBe(200);
		expect(await host.dispatchConfigured(principal)).toEqual([]);
		expect(calls).toBe(0);
		const db = Container.get(DataSource),
			prefix = Container.get(DatabaseConfig).tablePrefix,
			outbox = '"' + (prefix + 'nrj8n_mutation_outbox').replace(/"/g, '""') + '"';
		await db.query(
			`UPDATE ${outbox} SET available_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND topic='nrj8n.mcp.invoke'`,
			[project.id],
		);
		unknown = false;
		expect(await host.dispatchConfigured(principal)).toMatchObject([
			{ id: invId, status: 'completed' },
		]);
		expect(calls).toBe(1);
		expect((await stranger.get(path + '/invocations/' + invId)).status).toBe(404);
		expect((await actor.get(path + '/invocations/' + invId + '/output')).body.data.output).toEqual(
			output,
		);
		expect((await actor.get(path + '/invocations/' + invId + '/progress')).text).toContain(
			'completed',
		);
		tamperOutput = true;
		expect((await actor.get(path + '/invocations/' + invId + '/output')).status).toBe(409);
		tamperOutput = false;
		const revoked = await actor
			.patch(path + '/contracts/' + id)
			.set('Idempotency-Key', 'revoke')
			.send({ schemaVersion: 1, change: { version: 2, status: 'revoked' } });
		expect(revoked.body.data.contract.status).toBe('revoked');
		expect((await actor.get(path + '/invocations/' + invId + '/output')).status).toBe(404);
		expect((await reserve('revoked')).status).toBe(503);
		expect(await host.dispatchConfigured(principal)).toMatchObject([
			{ id, status: 'revoked', receiptId: 'revoked-proof' },
		]);
		expect(revokes).toBe(1);
		expect(calls).toBe(1);
	}, 90000);
});
