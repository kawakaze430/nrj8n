import {
	synthesizeDeterministicRule,
	evaluateCompiledRule,
	verifyCompilerHoldout,
} from '../../../prod-batch-10/features/r03-f47-deterministic-rules';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-10/features/r03-f47-ai-cost-compiler';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F47 (ai-cost-compiler) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000014700-CreateNrj8nR03F47Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_ai_cost_compilations_f47');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-10/features/r03-f47-ai-cost-compiler.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F47 bounded executable rule learner', () => {
	it('learns only on training, tests exactly 500 disjoint holdout cases and treats abstentions honestly', () => {
		const trace = (i: number, train: boolean) => ({
			runId: (train ? 'train-' : 'holdout-') + i,
			input: { message: 'Order ID: id-' + i + ' | end' },
			expected: 'id-' + i,
			baselineCostMicros: 100,
		});
		const training = Array.from({ length: 20 }, (_, i) => trace(i, true)),
			holdout = Array.from({ length: 500 }, (_, i) => trace(i, false));
		const rule = synthesizeDeterministicRule(
			training,
			{ paths: [['message']], delimiters: ['Order ID: ', ' | '] },
			'regex',
		);
		if (!rule) throw new Error('Fixture rule unavailable');
		expect(evaluateCompiledRule(rule, { message: 'Order ID: new | end' })).toEqual({
			matched: true,
			value: 'new',
		});
		expect(evaluateCompiledRule(rule, { message: 'Order ID: repeat Order ID: new | end' })).toEqual(
			{ matched: false },
		);
		expect(evaluateCompiledRule(rule, { message: 'x'.repeat(20000) })).toEqual({ matched: false });
		const ids = new Set(training.map((t) => t.runId)),
			rates = { fixedCostMicros: 10, runtimeCostMicrosPerSecond: 0, rateRevision: 'rate' };
		expect(verifyCompilerHoldout(rule, ids, holdout, rates)).toMatchObject({
			matches: 500,
			parityBps: 10000,
			costReductionBps: 9000,
			eligible: true,
		});
		expect(() =>
			verifyCompilerHoldout(rule, ids, [training[0], ...holdout.slice(1)], rates),
		).toThrow();
		const missing = { ...holdout[0], input: { message: 'missing delimiter' } };
		expect(verifyCompilerHoldout(rule, ids, [missing, ...holdout.slice(1)], rates)).toMatchObject({
			matches: 499,
			abstentions: 1,
			compiledCostMicros: 5100,
		});
		expect(
			verifyCompilerHoldout(rule, ids, holdout, { ...rates, fixedCostMicros: 40 }).eligible,
		).toBe(false);
	});
});
