import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-2/features/r03-f10-ai-router-dlp';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F10 (ai-router-dlp) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000011000-CreateNrj8nR03F10Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_ai_routing_traces_f10');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-2/features/r03-f10-ai-router-dlp.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F10 actual quote and budget guards', () => {
	const now = Date.now(),
		scope = { tenantId: 'tenant', workflowId: 'workflow' };
	const limits: FeatureModule.AiRouteLimits = {
		tier: 'balanced',
		maxCostMicros: 10000,
		maxLatencyMs: 5000,
		maxOutputTokens: 1000,
		allowLocalFallback: true,
	};
	const quote: FeatureModule.AiRouteQuote = {
		...scope,
		quoteId: 'quote',
		modelId: 'model',
		modelRevisionDigest: 'a'.repeat(64),
		tier: 'balanced',
		execution: 'external',
		costCeilingMicros: 5000,
		maxOutputTokens: 900,
		estimatedLatencyMs: 1000,
		expiresAtMs: now + 10000,
		policyDigest: 'b'.repeat(64),
	};
	it('does not invent a local model and rejects unaffordable/mismatched/expired routes', () => {
		expect(FeatureModule.selectAiQuote(scope, limits, [quote], now)?.quoteId).toBe('quote');
		expect(
			FeatureModule.selectAiQuote(scope, limits, [{ ...quote, costCeilingMicros: 11000 }], now),
		).toBeNull();
		expect(
			FeatureModule.selectAiQuote(scope, limits, [{ ...quote, tenantId: 'other' }], now),
		).toBeNull();
		expect(
			FeatureModule.selectAiQuote(scope, limits, [{ ...quote, expiresAtMs: now }], now),
		).toBeNull();
		expect(FeatureModule.selectAiQuote(scope, limits, [], now)).toBeNull();
		expect(FeatureModule.canReserveAiBudget(100, 200, 100, 400)).toBe(true);
		expect(FeatureModule.canReserveAiBudget(100, 200, 101, 400)).toBe(false);
		expect(
			FeatureModule.CreateAiRouteSchema.safeParse({
				workflowId: 'workflow',
				prompt: 'fixture',
				dlpMode: 'audit',
			}).success,
		).toBe(false);
	});
	it('validates trusted DLP and model receipts and flags actual overbudget/latency', () => {
		const receipt: FeatureModule.GuardedDlpReceipt = {
			...scope,
			operationId: 'op',
			runId: 'dlp-run',
			purpose: 'input',
			destinationType: 'r38_llm',
			status: 'ready',
			policyDigest: 'c'.repeat(64),
			expiresAtMs: now + 1000,
		};
		expect(FeatureModule.verifyGuardedDlp(scope, 'op', 'input', receipt, now).status).toBe('ready');
		expect(() =>
			FeatureModule.verifyGuardedDlp(scope, 'op', 'input', { ...receipt, tenantId: 'other' }, now),
		).toThrow();
		const model: FeatureModule.ModelExecutionReceipt = {
			...scope,
			operationId: 'route-id',
			quoteId: quote.quoteId,
			modelRevisionDigest: quote.modelRevisionDigest,
			receiptId: 'receipt',
			completed: true,
			billedMicros: 6000,
			elapsedMs: 6000,
			outputTokens: 400,
			outputText: 'fixture',
		};
		expect(FeatureModule.classifyAiReceipt(scope, 'route-id', quote, limits, model)).toMatchObject({
			overBudget: true,
			overLatency: true,
			overTokens: false,
		});
		expect(() =>
			FeatureModule.classifyAiReceipt(scope, 'route-id', quote, limits, {
				...model,
				operationId: 'other',
			}),
		).toThrow();
	});
});
