import { testDb } from '@n8n/backend-test-utils';
import { DatabaseConfig } from '@n8n/config';
import { DataSource } from '@n8n/db';
import { Container } from '@n8n/di';
import {
	createNrj8nQueryExecutor,
	Nrj8nMutationCoordinator,
	McpTypedNodeService,
	type McpTypedNodeAuthority,
	type VerifiedMcpCatalog,
} from 'n8n-core';
import { randomUUID } from 'node:crypto';

describe('F48 real PostgreSQL typed MCP catalog and strict canonical invocation', () => {
	beforeAll(async () => await testDb.init());
	afterAll(async () => await testDb.terminate());
	it('discovers only authorized pinned contracts, mounts transactionally, validates both directions and denies stale or invalid invocation', async () => {
		const source = Container.get(DataSource);
		if (source.options.type !== 'postgres') {
			expect(['sqlite', 'sqlite-pooled']).toContain(source.options.type);
			return;
		}
		const tenantId = randomUUID(),
			p = { tenantId, actorId: 'owner' },
			other = { tenantId: randomUUID(), actorId: 'owner' },
			prefix = Container.get(DatabaseConfig).tablePrefix;
		const db = createNrj8nQueryExecutor(
			{
				async query(sql, params, useStructuredResult) {
					const r = source.createQueryRunner();
					try {
						return await r.query(sql, params, useStructuredResult);
					} finally {
						await r.release();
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
		const fixture = '"f48_registry_' + randomUUID().replaceAll('-', '') + '"';
		await db.query(
			`CREATE TABLE ${fixture}(digest TEXT PRIMARY KEY,state TEXT NOT NULL,receipt TEXT NOT NULL)`,
		);
		try {
			const inputSchema = {
				type: 'object',
				properties: { count: { type: 'integer', minimum: 1 } },
				required: ['count'],
				additionalProperties: false,
			};
			const outputSchema = {
				type: 'object',
				properties: { answer: { type: 'integer' } },
				required: ['answer'],
				additionalProperties: false,
			};
			let unsafeEndpoint = false,
				wrongTenant = false,
				invalidReceipt = false,
				wrongOutput = false,
				invocations = 0;
			const authority: McpTypedNodeAuthority = {
				authorize: async (pr, w) =>
					pr.tenantId === tenantId && pr.actorId === 'owner' && w === 'workspace',
				discover: async (pr, i): Promise<VerifiedMcpCatalog> => ({
					tenantId: wrongTenant ? other.tenantId : pr.tenantId,
					workspaceId: i.workspaceId,
					sourceRef: i.direction === 'client' ? i.connectionRef : i.workflowId,
					sourceRevision: i.direction === 'client' ? 'revision-1' : i.workflowRevision,
					direction: i.direction,
					transport: i.direction === 'client' ? 'streamable-http' : 'native-workflow',
					...(i.direction === 'client'
						? {
								endpointUrl: unsafeEndpoint
									? 'https://127.0.0.1/mcp'
									: 'https://approved.example.com/mcp',
							}
						: {}),
					approvedScopes: ['read:tool'],
					tools:
						i.direction === 'client'
							? [
									{ name: 'lookup', inputSchema, outputSchema, requiredScopes: ['read:tool'] },
									{
										name: 'unsafe-scope',
										inputSchema,
										outputSchema,
										requiredScopes: ['admin:all'],
									},
									{ name: 'no-output-schema', inputSchema, requiredScopes: ['read:tool'] },
								]
							: [{ name: 'workflow', inputSchema, outputSchema, requiredScopes: ['read:tool'] }],
				}),
				register: async (tx, _pr, b, _descriptors, action) => {
					const state = action === 'mount' ? 'mounted' : action === 'pause' ? 'paused' : 'archived',
						receipt = 'registry-' + state;
					await tx.query(
						`INSERT INTO ${fixture}(digest,state,receipt) VALUES($1,$2,$3) ON CONFLICT(digest) DO UPDATE SET state=EXCLUDED.state,receipt=EXCLUDED.receipt`,
						[b.catalogDigest, state, receipt],
					);
					return {
						catalogDigest: invalidReceipt ? 'wrong' : b.catalogDigest,
						registryReceipt: receipt,
						state,
					};
				},
				invokePinned: async (_pr, b, d, key, args) => {
					const row = (
						await db.query<{ state: string; receipt: string }>(
							`SELECT state,receipt FROM ${fixture} WHERE digest=$1`,
							[b.catalogDigest],
						)
					).rows[0];
					if (!row || row.state !== 'mounted' || !key)
						throw Error('Canonical registry not mounted.');
					invocations++;
					return {
						contractDigest: d.contractDigest,
						registryReceipt: row.receipt,
						output: wrongOutput
							? { answer: 'invalid' }
							: { answer: (args as { count: number }).count },
					};
				},
			};
			const service = new McpTypedNodeService(db, coordinator, authority),
				input = { direction: 'client', workspaceId: 'workspace', connectionRef: 'connection' };
			await expect(service.create(other, 'foreign', input)).rejects.toMatchObject({
				code: 'MCP_TYPED_ACCESS_DENIED',
			});
			await expect(
				service.create(p, 'fake', {
					...input,
					endpointUrl: 'https://example.invalid',
					inputSchemaJson: inputSchema,
				}),
			).rejects.toThrow();
			unsafeEndpoint = true;
			await expect(service.create(p, 'private', input)).rejects.toThrow('public HTTPS hostname');
			unsafeEndpoint = false;
			wrongTenant = true;
			await expect(service.create(p, 'tenant', input)).rejects.toMatchObject({
				code: 'MCP_TYPED_SCOPE_MISMATCH',
			});
			wrongTenant = false;
			const c = (await service.create(p, 'discover', input)).result;
			expect(c.catalog.available).toHaveLength(1);
			expect(c.catalog.unavailable).toEqual([
				{ name: 'unsafe-scope', reason: 'scope_denied' },
				{ name: 'no-output-schema', reason: 'unsupported_contract' },
			]);
			expect((await service.create(p, 'discover', input)).deduplicated).toBe(true);
			const tool = c.catalog.available[0];
			if (!tool) throw Error('Typed tool missing.');
			expect(tool).toMatchObject({ nodeVersion: 1.2, name: 'lookup' });
			const invoke = {
				toolName: 'lookup',
				contractDigest: tool.contractDigest,
				arguments: { count: 2 },
			};
			await expect(service.invoke(p, c.id, 'before', invoke)).rejects.toMatchObject({
				code: 'MCP_TYPED_NOT_MOUNTED',
			});
			invalidReceipt = true;
			await expect(
				service.update(p, c.id, 'invalid-mount', { version: 1, action: 'mount' }),
			).rejects.toMatchObject({ code: 'MCP_TYPED_RECEIPT_INVALID' });
			invalidReceipt = false;
			expect((await db.query(`SELECT * FROM ${fixture}`)).rowCount).toBe(0);
			const attempts = await Promise.allSettled(
				Array.from(
					{ length: 10 },
					async (_, i) =>
						await service.update(p, c.id, 'race-' + i, { version: 1, action: 'mount' }),
				),
			);
			expect(attempts.filter((a) => a.status === 'fulfilled')).toHaveLength(1);
			await expect(
				service.invoke(p, c.id, 'bad-input', { ...invoke, arguments: { count: '2' } }),
			).rejects.toThrow('schema validation failed');
			await expect(
				service.invoke(p, c.id, 'extra', { ...invoke, arguments: { count: 2, admin: true } }),
			).rejects.toThrow('schema validation failed');
			await expect(
				service.invoke(p, c.id, 'pin', { ...invoke, contractDigest: 'a'.repeat(64) }),
			).rejects.toMatchObject({ code: 'MCP_TYPED_CONTRACT_DENIED' });
			expect(invocations).toBe(0);
			expect(await service.invoke(p, c.id, 'good', invoke)).toEqual({ answer: 2 });
			wrongOutput = true;
			await expect(service.invoke(p, c.id, 'bad-output', invoke)).rejects.toThrow(
				'schema validation failed',
			);
			wrongOutput = false;
			expect(
				(await service.update(p, c.id, 'pause', { version: 2, action: 'pause' })).result.status,
			).toBe('paused');
			await expect(service.invoke(p, c.id, 'paused', invoke)).rejects.toMatchObject({
				code: 'MCP_TYPED_NOT_MOUNTED',
			});
			await service.update(p, c.id, 'archive', { version: 3, action: 'archive' });
			const exported = (
				await service.create(p, 'export', {
					direction: 'export',
					workspaceId: 'workspace',
					workflowId: 'w1',
					workflowRevision: 'rev-1',
				})
			).result;
			expect(exported.catalog.available).toHaveLength(1);
			expect(exported.sourceRevision).toBe('rev-1');
			expect(
				(await service.update(p, exported.id, 'mount-export', { version: 1, action: 'mount' }))
					.result.status,
			).toBe('mounted');
			const table = '"' + (prefix + 'nrj8n_typed_mcp_catalogs_f48').replace(/"/g, '""') + '"';
			await expect(db.query(`DELETE FROM ${table} WHERE id=$1`, [c.id])).rejects.toThrow(
				'Typed MCP catalog history is immutable',
			);
			expect(
				JSON.stringify(
					(await db.query(`SELECT * FROM ${table} WHERE tenant_id=$1`, [tenantId])).rows,
				),
			).not.toContain('approved.example.com');
		} finally {
			await db.query(`DROP TABLE ${fixture}`);
		}
	}, 90_000);
});
