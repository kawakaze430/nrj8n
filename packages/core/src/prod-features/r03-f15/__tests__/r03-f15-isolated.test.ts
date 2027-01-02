import {
	evaluateCiGate,
	type CiGatePolicy,
	type CiRunEvidence,
} from '../../../prod-batch-3/features/r03-f15-ci-evidence';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-3/features/r03-f15-ci-regression';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F15 (ci-regression) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000011500-CreateNrj8nR03F15Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_ci_regression_runs_f15');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-3/features/r03-f15-ci-regression.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F15 exact quality policy', () => {
	it('blocks missing/skipped checks, inconsistent reports and measured over-budget load', () => {
		const policy: CiGatePolicy = {
			policyId: 'gate',
			revision: 'v1',
			workflowRef: 'ci',
			requiredJobs: ['build'],
			requiredReports: [{ reportId: 'load', kind: 'load' }],
			maxRuntimeMs: 480000,
			maxLoadP95Ms: 250,
		};
		const evidence: CiRunEvidence = {
			tenantId: 'tenant',
			repositoryRef: 'owner/repo',
			headSha: 'a'.repeat(40),
			runId: '1',
			attempt: 1,
			workflowRef: 'ci',
			startedAtMs: 1,
			completedAtMs: 1001,
			jobs: [{ name: 'build', jobId: 'job', status: 'completed', conclusion: 'success' }],
			reports: [
				{
					reportId: 'load',
					kind: 'load',
					artifactDigest: 'b'.repeat(64),
					total: 2,
					passed: 2,
					failed: 0,
					skipped: 0,
					latencySamplesMs: [100, 120],
				},
			],
			keyId: 'key',
		};
		expect(evaluateCiGate(policy, evidence)).toMatchObject({ gatePassed: true, loadP95Ms: 120 });
		expect(evaluateCiGate(policy, { ...evidence, jobs: [] }).gatePassed).toBe(false);
		expect(
			evaluateCiGate(policy, {
				...evidence,
				jobs: [{ ...evidence.jobs[0], conclusion: 'skipped' }],
			}).gatePassed,
		).toBe(false);
		expect(
			evaluateCiGate(policy, {
				...evidence,
				reports: [{ ...evidence.reports[0], latencySamplesMs: [100, 300] }],
			}).gatePassed,
		).toBe(false);
		expect(() =>
			evaluateCiGate(policy, { ...evidence, reports: [{ ...evidence.reports[0], total: 5 }] }),
		).toThrow();
	});
});
