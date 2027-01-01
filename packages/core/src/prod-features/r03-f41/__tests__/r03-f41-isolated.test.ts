import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-9/features/r03-f41-durable-execution';

import {
	buildJournalEvent,
	verifyDurableJournal,
	validateStepDagOrder,
	JOURNAL_GENESIS,
} from '../../../prod-batch-9/features/r03-f41-journal';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F41 (durable-execution) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000014100-CreateNrj8nR03F41Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_execution_journal_f41');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-9/features/r03-f41-durable-execution.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F41 deterministic journal and checkpoint graph', () => {
	it('topologically sorts deterministically and rejects duplicate/unknown/self/cyclic dependencies', () => {
		expect(
			validateStepDagOrder([
				{ stepId: 'b', dependsOn: ['a'] },
				{ stepId: 'a', dependsOn: [] },
			]),
		).toEqual({ topologicalOrder: ['a', 'b'], isAcyclic: true });
		expect(() => validateStepDagOrder([{ stepId: 'a', dependsOn: ['missing'] }])).toThrow();
		expect(() =>
			validateStepDagOrder([
				{ stepId: 'a', dependsOn: [] },
				{ stepId: 'a', dependsOn: [] },
			]),
		).toThrow();
		expect(
			validateStepDagOrder([
				{ stepId: 'a', dependsOn: ['b'] },
				{ stepId: 'b', dependsOn: ['a'] },
			]).isAcyclic,
		).toBe(false);
	});
	it('detects tampering and sequence gaps', () => {
		const runId = 'a'.repeat(64),
			tenantId = 'tenant';
		const first = buildJournalEvent({
			tenantId,
			runId,
			sequence: 1,
			prevHash: JOURNAL_GENESIS,
			kind: 'execution_created',
			stepId: null,
			data: { planDigest: 'b'.repeat(64) },
		});
		const second = buildJournalEvent({
			tenantId,
			runId,
			sequence: 2,
			prevHash: first.eventHash,
			kind: 'step_reserved',
			stepId: 'a',
			data: { inputDigest: 'c'.repeat(64) },
		});
		expect(verifyDurableJournal(tenantId, runId, [first, second])).toEqual({
			sequence: 2,
			tailHash: second.eventHash,
		});
		expect(() =>
			verifyDurableJournal(tenantId, runId, [
				first,
				{ ...second, data: { inputDigest: 'd'.repeat(64) } },
			]),
		).toThrow();
		expect(() => verifyDurableJournal(tenantId, runId, [second])).toThrow();
	});
});
