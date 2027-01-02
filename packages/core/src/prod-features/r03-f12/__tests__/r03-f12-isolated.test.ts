import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-3/features/r03-f12-mcp-tool-contract';

import { validateMcpPayload } from '../../../prod-batch-3/features/r03-f12-strict-schema';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F12 (mcp-tool-contract) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000011200-CreateNrj8nR03F12Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_mcp_tool_contracts_f12');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-3/features/r03-f12-mcp-tool-contract.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F12 Draft 2020-12 strict typed MCP payload', () => {
	it('rejects implicit coercion, extra keys and nested schema mismatches', () => {
		const schema = {
			type: 'object',
			properties: { x: { type: 'integer', minimum: 1 }, kind: { enum: ['a', 'b'] } },
			required: ['x', 'kind'],
			additionalProperties: false,
		};
		expect(validateMcpPayload(schema, { x: 1, kind: 'a' })).toMatch(/^[a-f0-9]{64}$/);
		for (const v of [
			{ x: '1', kind: 'a' },
			{ x: 0, kind: 'a' },
			{ x: 1, kind: 'c' },
			{ x: 1, kind: 'a', extra: true },
		])
			expect(() => validateMcpPayload(schema, v)).toThrow();
		expect(() =>
			validateMcpPayload({ ...schema, $ref: 'https://example.com/schema' }, {}),
		).toThrow();
	});
});
