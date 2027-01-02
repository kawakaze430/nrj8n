import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	McpToolContractService,
	toolReceiptSigningBytes,
	mcpContractDigest,
	type McpAuthority,
	type McpToolContractPayload,
	type ToolReceipt,
} from 'n8n-core';
describe('F12 strict MCP gateway contract and invocation', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('requires registry, exact capability and independent approval and verifies native invocation receipt', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			owner = { tenantId, actorId: 'owner' },
			worker = { tenantId, actorId: 'worker' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const runner = source.createQueryRunner();
					try {
						return await runner.query(sql, params, useStructuredResult);
					} finally {
						await runner.release();
					}
				},
			},
			prefix,
		);
		const coordinator = new Nrj8nMutationCoordinator({
			databaseType: source.options.type,
			createRunner: () => source.createQueryRunner(),
			tablePrefix: prefix,
		});
		const key = generateKeyPairSync('ed25519'),
			input = { toolName: 'stripe.tool', schemaVersion: '1.0.0' };
		const definition: McpToolContractPayload = {
			tenantId,
			...input,
			description: 'fixture',
			registryRef: 'r38-tool',
			readOnly: false,
			inputSchema: {
				type: 'object',
				properties: {
					amount: { type: 'integer', minimum: 1 },
					meta: {
						type: 'object',
						properties: { kind: { enum: ['invoice', 'refund'] } },
						required: ['kind'],
						additionalProperties: false,
					},
				},
				required: ['amount', 'meta'],
				additionalProperties: false,
			},
			outputSchema: {
				type: 'object',
				properties: { ok: { type: 'boolean' } },
				required: ['ok'],
				additionalProperties: false,
			},
		};
		let registryAvailable = false,
			capability = false,
			approval = false,
			unknown = false;
		const args = { amount: 10, meta: { kind: 'invoice' } },
			values = new Map<string, unknown>([
				['valid', args],
				['bad', { amount: '10', meta: { kind: 'invoice' } }],
			]);
		const receipts = new Map<string, { receipt: ToolReceipt; output: unknown }>();
		let calls = 0;
		const authority: McpAuthority = {
			authorize: async (p, tool) => p.tenantId === tenantId && tool === input.toolName,
			readDefinition: async () => definition,
			syncRegistry: async (_p, c, digest) =>
				registryAvailable
					? {
							tenantId,
							toolName: c.toolName,
							schemaVersion: c.schemaVersion,
							contractDigest: digest,
							registryRef: c.registryRef,
							registered: true,
							receiptId: 'registry-receipt',
						}
					: null,
			readInput: async (_p, ref) => values.get(ref),
			verifyCapability: async (_p, r) =>
				capability &&
				r.actorId === 'owner' &&
				r.capabilityRef === 'cap' &&
				r.inputDigest === mcpContractDigest(args),
			verifyApproval: async (_p, r) =>
				approval && r.approvalId === 'human-decision' && r.inputDigest === mcpContractDigest(args),
			canInvokeIdempotently: async () => true,
			lookupInvocation: async (_p, r) => {
				if (unknown) return { state: 'unknown' };
				const saved = receipts.get(r.operationId);
				return saved ? { state: 'found', ...saved } : { state: 'absent' };
			},
			resolveSigner: async () => key.publicKey,
			invoke: async (_p, r, value) => {
				expect(value).toEqual(args);
				calls++;
				const output = { ok: true },
					base = {
						tenantId,
						toolName: r.toolName,
						schemaVersion: r.schemaVersion,
						contractDigest: r.contractDigest,
						invocationId: r.invocationId,
						operationId: r.operationId,
						inputDigest: r.inputDigest,
						outputDigest: mcpContractDigest(output),
						outputRef: 'result-ref',
						receiptId: 'receipt',
						keyId: 'signer',
					};
				const receipt = {
					...base,
					signatureHex: sign(null, toolReceiptSigningBytes(base), key.privateKey).toString('hex'),
				};
				const result = { receipt, output };
				receipts.set(r.operationId, result);
				return result;
			},
		};
		const service = new McpToolContractService(db, coordinator, authority);
		await expect(
			service.create({ ...owner, tenantId: randomUUID() }, 'bad', input),
		).rejects.toMatchObject({ code: 'MCP_FORBIDDEN' });
		const contract = await service.create(owner, 'register', input);
		expect(contract).toMatchObject({ status: 'local_pending', degradedFallbackUsed: true });
		const invoke = {
			contractId: contract.id,
			inputRef: 'valid',
			capabilityRef: 'cap',
			approvalId: 'human-decision',
		};
		await expect(service.invoke(owner, 'invoke', invoke)).rejects.toMatchObject({
			code: 'MCP_NOT_ACTIVE',
		});
		await expect(service.sync(worker, contract.id)).rejects.toMatchObject({
			code: 'MCP_REGISTRY_UNCONFIRMED',
		});
		registryAvailable = true;
		const active = await service.dispatch(worker, 'sync');
		expect(active).toMatchObject({ status: 'active', version: 2 });
		await expect(
			service.invoke(owner, 'bad-input', { ...invoke, inputRef: 'bad' }),
		).rejects.toThrow('MCP JSON schema validation failed');
		await expect(service.invoke(owner, 'cap', invoke)).rejects.toMatchObject({
			code: 'MCP_CAPABILITY_REQUIRED',
		});
		capability = true;
		await expect(service.invoke(owner, 'approval', invoke)).rejects.toMatchObject({
			code: 'MCP_APPROVAL_REQUIRED',
		});
		approval = true;
		const reserved = await service.invoke(owner, 'invoke', invoke);
		expect((await service.invoke(owner, 'invoke', invoke)).deduplicated).toBe(true);
		unknown = true;
		await expect(service.execute(worker, reserved.result.id)).rejects.toMatchObject({
			code: 'MCP_PROVIDER_UNKNOWN',
		});
		expect(calls).toBe(0);
		unknown = false;
		expect(await service.dispatch(worker, 'invoke')).toMatchObject({
			status: 'completed',
			outputRef: 'result-ref',
		});
		expect(calls).toBe(1);
		expect(await service.execute(worker, reserved.result.id)).toMatchObject({
			status: 'completed',
		});
		expect(calls).toBe(1);
		expect(await service.getById({ ...owner, tenantId: randomUUID() }, contract.id)).toBeNull();
		const queuedBeforeRevoke = await service.invoke(owner, 'before-revoke', invoke);
		await service.update(owner, contract.id, 'revoke', { version: 2, status: 'revoked' });
		await expect(service.execute(worker, queuedBeforeRevoke.result.id)).rejects.toMatchObject({
			code: 'MCP_NOT_ACTIVE',
		});
		expect(calls).toBe(1);
		await expect(service.invoke(owner, 'after-revoke', invoke)).rejects.toMatchObject({
			code: 'MCP_NOT_ACTIVE',
		});
	});
});
