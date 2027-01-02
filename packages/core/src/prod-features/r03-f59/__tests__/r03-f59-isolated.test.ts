import {
	compileVerifiedDag,
	compileSafeExpression,
	mockRunVerifiedDag,
	type CandidateDag,
	type OperationContract,
} from '../../../prod-batch-12/features/r03-f59-verified-dag';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-12/features/r03-f59-nl-dag-synthesizer';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F59 (nl-dag-synthesizer) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000015900-CreateNrj8nR03F59Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_nl_dag_synthesizer_f59');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-12/features/r03-f59-nl-dag-synthesizer.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F59 restricted typed DAG', () => {
	it('compiles symbolic ancestor references and rejects cross-branch and executable literals', () => {
		const contracts: OperationContract[] = [
			{
				operationRef: 'read',
				nodeType: 'n8n-nodes-base.set',
				nodeVersion: 1,
				effect: 'pure',
				inputs: { n: 'integer' },
				requiredInputs: ['n'],
				outputs: { value: 'integer' },
				requiredCredentialTypes: [],
			},
			{
				operationRef: 'write',
				nodeType: 'n8n-nodes-base.slack',
				nodeVersion: 1,
				effect: 'write',
				inputs: { n: 'integer' },
				requiredInputs: ['n'],
				outputs: { ok: 'boolean' },
				requiredCredentialTypes: ['slack'],
			},
		];
		const c: CandidateDag = {
			nodes: [
				{ id: 'root', operationRef: 'read', parameters: { n: { kind: 'sample', field: 'count' } } },
				{
					id: 'child',
					operationRef: 'write',
					parameters: { n: { kind: 'step', stepId: 'root', field: 'value' } },
				},
			],
			edges: [{ from: 'root', to: 'child' }],
		};
		const graph = compileVerifiedDag(c, contracts, { count: 'integer' });
		expect(graph.topologicalOrder).toEqual(['root', 'child']);
		expect(graph.requiredCredentialTypes).toEqual(['slack']);
		expect(
			mockRunVerifiedDag(graph, { count: 1 }, { read: { value: 2 }, write: { ok: true } }).trace,
		).toHaveLength(2);
		expect(() =>
			compileVerifiedDag({ ...c, edges: [] }, contracts, { count: 'integer' }),
		).toThrow();
		expect(() =>
			compileVerifiedDag({ ...c, edges: [...c.edges, { from: 'child', to: 'root' }] }, contracts, {
				count: 'integer',
			}),
		).toThrow();
		expect(() =>
			compileSafeExpression({ kind: 'literal', value: '={{ process.exit() }}' }),
		).toThrow();
		expect(() =>
			mockRunVerifiedDag(graph, { count: '1' }, { read: { value: 2 }, write: { ok: true } }),
		).toThrow();
	});
});
