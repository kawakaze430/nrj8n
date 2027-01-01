import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import {
	compileTypedMcpContract,
	assertTypedMcpPin,
	discoverBoundedMcpTools,
	validateTypedMcpInput,
	validateTypedMcpOutput,
} from 'n8n-core';

describe('F48 actual SDK typed tool protocol', () => {
	it('discovers a real in-memory MCP tool and rejects invalid input before tool call and invalid output afterwards', async () => {
		const inputSchema = {
			type: 'object' as const,
			properties: { count: { type: 'integer' } },
			required: ['count'],
			additionalProperties: false,
		};
		const outputSchema = {
			type: 'object' as const,
			properties: { answer: { type: 'integer' } },
			required: ['answer'],
			additionalProperties: false,
		};
		const server = new Server(
				{ name: 'typed-fixture', version: '1' },
				{ capabilities: { tools: {} } },
			),
			client = new Client({ name: 'typed-client', version: '1' }, { capabilities: {} });
		const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
		let calls = 0;
		server.setRequestHandler(ListToolsRequestSchema, async () => ({
			tools: [{ name: 'count', inputSchema, outputSchema }],
		}));
		server.setRequestHandler(CallToolRequestSchema, async (request) => {
			calls++;
			return { content: [], structuredContent: { answer: request.params.arguments?.count } };
		});
		try {
			await server.connect(serverTransport);
			await client.connect(clientTransport);
			const catalog = await discoverBoundedMcpTools(
				async (cursor) => await client.listTools({ cursor }),
			);
			expect(catalog).toHaveLength(1);
			const contract = compileTypedMcpContract(catalog[0]);
			assertTypedMcpPin(contract, contract.contractDigest);
			expect(() => validateTypedMcpInput(contract, { count: '2' })).toThrow();
			expect(calls).toBe(0);
			validateTypedMcpInput(contract, { count: 2 });
			const result = await client.callTool({ name: 'count', arguments: { count: 2 } });
			validateTypedMcpOutput(contract, result.structuredContent);
			expect(result.structuredContent).toEqual({ answer: 2 });
			expect(calls).toBe(1);
			expect(() => validateTypedMcpOutput(contract, { answer: '2' })).toThrow();
			expect(() => assertTypedMcpPin(contract, 'a'.repeat(64))).toThrow();
		} finally {
			await client.close();
			await server.close();
		}
	});
	it('does not loop when native catalog repeats a cursor', async () => {
		await expect(
			discoverBoundedMcpTools(async () => ({ tools: [], nextCursor: 'same' })),
		).rejects.toThrow('repeated MCP pagination cursor');
	});
});
