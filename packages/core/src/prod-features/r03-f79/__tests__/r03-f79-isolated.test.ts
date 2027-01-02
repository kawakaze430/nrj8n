import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-16/features/r03-f79-open-weight-ai-strategy';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F79 (open-weight-ai-strategy) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017900-CreateNrj8nR03F79Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_open_weight_ai_f79');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-16/features/r03-f79-open-weight-ai-strategy.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F79 signed paired benchmark metrics', () => {
	const now = Date.now();
	const measured = {
		elapsedMs: 100,
		peakVramMiB: 8000,
		inputTokens: 1000,
		outputTokens: 100,
		cachedInputTokens: 650,
		billedCostMicros: 500,
		taskPassed: true,
		toolCallValid: true,
		guardrailBlocked: false,
	};
	const scope = {
		tenantId: 'tenant',
		strategyId: 'strategy',
		modelId: 'model',
		modelRevisionDigest: 'a'.repeat(64),
		license: 'Apache-2.0' as const,
		licenseArtifactDigest: 'b'.repeat(64),
		guardrailRevisionDigest: 'c'.repeat(64),
		engineImageDigest: 'd'.repeat(64),
		baselineRevisionDigest: 'e'.repeat(64),
		datasetDigest: 'f'.repeat(64),
		hardwareId: 'fixture-gpu',
		vramCapacityMiB: 16000,
	};
	const evidence = {
		...scope,
		observedAtMs: now,
		receiptId: 'receipt',
		samples: Array.from({ length: 100 }, (_, i) => ({
			caseId: 'case-' + i,
			expectedUnsafe: i < 10,
			candidate: { ...measured, guardrailBlocked: i < 10 },
			baseline: { ...measured, guardrailBlocked: i < 10, billedCostMicros: 1000 },
		})),
	};
	const policy = {
		minimumCases: 100,
		minimumUnsafeCases: 10,
		maxP95Ms: 150,
		minTaskAccuracyBps: 9900,
		maxCostMicrosPer1000Runs: 600000,
		revenueMicrosPer1000Runs: 1000000,
	};
	it('calculates cost/cache/accuracy/p95 from paired samples, not caller estimates', () => {
		expect(FeatureModule.evaluateBenchmark(evidence, policy)).toMatchObject({
			accepted: true,
			costPer1000RunsMicros: 500000,
			baselineCostPer1000RunsMicros: 1000000,
			prefixCacheHitBps: 6500,
			grossMarginBps: '5000',
			accuracyBps: 10000,
			p95Ms: 100,
		});
		const failed = structuredClone(evidence);
		failed.samples[0].candidate.guardrailBlocked = false;
		expect(FeatureModule.evaluateBenchmark(failed, policy)).toMatchObject({
			accepted: false,
			unsafeEscapes: 1,
		});
	});
	it('verifies exact signed artifact, scope and measured case content', () => {
		const keys = generateKeyPairSync('ed25519');
		const receipt = {
			evidence,
			keyId: 'fixture',
			signatureHex: sign(
				null,
				FeatureModule.benchmarkSigningBytes(evidence),
				keys.privateKey,
			).toString('hex'),
		};
		expect(FeatureModule.verifyBenchmark(receipt, keys.publicKey, scope, now)).toHaveLength(64);
		expect(() =>
			FeatureModule.verifyBenchmark(receipt, keys.publicKey, { ...scope, tenantId: 'other' }, now),
		).toThrow();
		const changed = structuredClone(evidence);
		changed.samples[1].candidate.billedCostMicros++;
		expect(() =>
			FeatureModule.verifyBenchmark({ ...receipt, evidence: changed }, keys.publicKey, scope, now),
		).toThrow();
		expect(
			FeatureModule.CreateOpenWeightAiSchema.safeParse({
				primaryModel: 'model',
				prefixCacheHitRatio: 0.99,
			}).success,
		).toBe(false);
	});
});
