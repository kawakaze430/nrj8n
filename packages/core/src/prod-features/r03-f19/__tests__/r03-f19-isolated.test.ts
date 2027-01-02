import {
	convertWorkflowExport,
	buildDisabledWorkflow,
} from '../../../prod-batch-4/features/r03-f19-workflow-import';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-4/features/r03-f19-importer-templates';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F19 (importer-templates) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000011900-CreateNrj8nR03F19Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_importer_templates_f19');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-4/features/r03-f19-importer-templates.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F19 supported export conversion', () => {
	it('strips raw credentials and executable parameters, preserves main ports, rejects unknown/cycles', () => {
		const preview = convertWorkflowExport('n8n', {
			nodes: [
				{ name: 'Start', type: 'n8n-nodes-base.manualTrigger' },
				{
					name: 'HTTP',
					type: 'n8n-nodes-base.httpRequest',
					parameters: { url: 'SECRET' },
					credentials: { auth: 'SECRET' },
				},
			],
			connections: { Start: { main: [[], [{ node: 'HTTP', type: 'main', index: 0 }]] } },
		});
		expect(preview.edges).toEqual([
			{ from: 'step-1', to: 'step-2', outputIndex: 1, inputIndex: 0 },
		]);
		expect(JSON.stringify(preview)).not.toContain('SECRET');
		const draft = buildDisabledWorkflow(preview, 'Fixture', {
			'n8n-nodes-base.manualTrigger': 1,
			'n8n-nodes-base.httpRequest': 2,
		});
		expect(draft.active).toBe(false);
		expect(draft.nodes[1].parameters).toEqual({});
		expect(() =>
			buildDisabledWorkflow(
				convertWorkflowExport('n8n', {
					nodes: [{ name: 'code', type: 'n8n-nodes-base.code' }],
					connections: {},
				}),
				'Unsafe',
				{},
			),
		).toThrow();
		expect(() =>
			convertWorkflowExport('custom', {
				nodes: [
					{ id: 'a', type: 'n8n-nodes-base.set' },
					{ id: 'b', type: 'n8n-nodes-base.if' },
				],
				edges: [
					{ from: 'a', to: 'b' },
					{ from: 'b', to: 'a' },
				],
			}),
		).toThrow();
	});
});
