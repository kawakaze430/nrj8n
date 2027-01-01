import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-15/features/r03-f73-workflow-runbook';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F73 (workflow-runbook) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017300-CreateNrj8nR03F73Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_workflow_runbook_f73');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-15/features/r03-f73-workflow-runbook.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F73 workflow AST and safe runbook compiler', () => {
	it('uses synthetic Mermaid node aliases, rejects unknown connections and preserves real loops without leaking credentials', () => {
		const workflow = {
			nodes: [
				{
					id: 'a',
					name: 'raw-a',
					type: '@n8n/n8n-nodes-langchain.agent',
					credentials: { fixture: 'PRIVATE_FIXTURE_VALUE' },
				},
				{ id: 'b', name: 'raw-b', type: 'n8n-nodes-base.httpRequest' },
			],
			connections: {
				'raw-a': { main: [[{ node: 'raw-b', type: 'main', index: 0 }]] },
				'raw-b': { main: [[{ node: 'raw-a', type: 'main', index: 0 }]] },
			},
		};
		const graph = FeatureModule.extractRunbookGraph(workflow, {
			a: 'Safe " ] click n1 javascript:evil',
			b: 'Second',
		});
		const revision = {
			workflowId: 'workflow',
			revisionRef: 'save-1',
			sequence: 1,
			gitCommitSha: 'a'.repeat(40),
			workflowContentDigest: 'b'.repeat(64),
			title: 'Approved title',
			graph,
			policy: {
				credentialScopes: ['invoice:read'],
				slaTargetMs: 5000,
				escalationRef: 'ops',
				policyDigest: 'c'.repeat(64),
			},
		};
		const runbook = FeatureModule.compileRunbook(revision);
		expect(runbook).toMatchObject({ nodeCount: 2, edgeCount: 2, cycleDetected: true });
		expect(runbook.mermaidDiagram).not.toContain('javascript:');
		expect(JSON.stringify(runbook)).not.toContain('PRIVATE_FIXTURE_VALUE');
		expect(runbook.markdownRunbook).toContain('invoice:read');
		expect(
			FeatureModule.compileRunbook({
				...revision,
				graph: { nodes: [...graph.nodes].reverse(), edges: [...graph.edges].reverse() },
			}).runbookDigestSha256,
		).toBe(runbook.runbookDigestSha256);
		expect(
			FeatureModule.compileRunbook({ ...revision, workflowContentDigest: 'd'.repeat(64) })
				.runbookDigestSha256,
		).not.toBe(runbook.runbookDigestSha256);
		expect(() =>
			FeatureModule.extractRunbookGraph(
				{ ...workflow, connections: { missing: { main: [[]] } } },
				{ a: 'A', b: 'B' },
			),
		).toThrow();
	});
});
