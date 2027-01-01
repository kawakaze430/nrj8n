import {
	compileTypedMcpContract,
	compileTypedMcpCatalog,
	validateTypedMcpInput,
	validateTypedMcpOutput,
	validateTypedMcpEndpoint,
	assertTypedMcpPin,
} from '../../../prod-batch-10/features/r03-f48-typed-catalog';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-10/features/r03-f48-mcp-typed-nodes';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F48 (mcp-typed-nodes) isolated branch verification', () => {
	it('exports domain schemas and service symbols cleanly', () => {
		const exportedKeys = Object.keys(FeatureModule);
		expect(exportedKeys.length).toBeGreaterThan(0);
		const hasServiceOrClass = exportedKeys.some(
			(k) => typeof (FeatureModule as Record<string, unknown>)[k] === 'function',
		);
		expect(hasServiceOrClass).toBe(true);
	});

	it('ships idempotent PostgreSQL migration DDL with tenant_id and version columns', () => {
		const migrationPath = resolve(
			repositoryRoot,
			'packages/@n8n/db/src/migrations/postgres/177000014800-CreateNrj8nR03F48Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_mcp_typed_nodes_f48');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-10/features/r03-f48-mcp-typed-nodes.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F48 strict typed MCP schema', () => {
	it('compiles closed input/output contracts without coercion and rejects unsupported scope', () => {
		const inputSchema = {
			type: 'object',
			properties: { count: { type: 'integer' } },
			required: ['count'],
			additionalProperties: false,
		};
		const outputSchema = {
			type: 'object',
			properties: { done: { type: 'boolean' } },
			required: ['done'],
			additionalProperties: false,
		};
		const tool = { name: 'tool', inputSchema, outputSchema, requiredScopes: ['read:tool'] };
		const result = compileTypedMcpCatalog(
			[
				tool,
				{ ...tool, name: 'denied', requiredScopes: ['admin'] },
				{ ...tool, name: 'missing', outputSchema: undefined },
			],
			['read:tool'],
		);
		expect(result.available).toHaveLength(1);
		expect(result.unavailable).toHaveLength(2);
		const c = compileTypedMcpContract(tool);
		expect(() => validateTypedMcpInput(c, { count: 1 })).not.toThrow();
		expect(() => validateTypedMcpInput(c, { count: '1' })).toThrow();
		expect(() => validateTypedMcpInput(c, { count: 1, extra: true })).toThrow();
		expect(() => validateTypedMcpOutput(c, { done: 'true' })).toThrow();
		expect(() => assertTypedMcpPin(c, 'a'.repeat(64))).toThrow();
		for (const url of [
			'http://example.com',
			'https://127.0.0.1',
			'https://169.254.169.254',
			'https://[::1]',
			'https://metadata.google.internal',
			'https://user:password@example.com',
		])
			expect(() => validateTypedMcpEndpoint(url)).toThrow();
		expect(validateTypedMcpEndpoint('https://approved.example.com/mcp')).toBe(
			'https://approved.example.com',
		);
	});
});
