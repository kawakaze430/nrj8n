import { generateKeyPairSync } from 'node:crypto';
import {
	aggregateShadowPairs,
	shadowOperationId,
	signShadowReceipt,
	verifyShadowReceipt,
	ShadowWriteSink,
	type ShadowReceipt,
} from '../../../prod-batch-10/features/r03-f46-shadow-evidence';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-10/features/r03-f46-shadow-eval';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F46 (shadow-eval) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000014600-CreateNrj8nR03F46Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_shadow_eval_runs_f46');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-10/features/r03-f46-shadow-eval.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F46 signed shadow evidence and exact cohort', () => {
	it('does not trust changed receipt scope or missing cases, and refuses unsafe or insufficient runs', () => {
		const keys = generateKeyPairSync('ed25519'),
			sink = new ShadowWriteSink();
		expect(() => sink.rejectWrite()).toThrow('External write blocked');
		expect(sink.blockedWrites).toBe(1);
		const c = {
			tenantId: 'tenant',
			workflowId: 'workflow',
			baselineRevision: 'base',
			candidateRevision: 'draft',
			runId: 'run',
			eventId: 'event',
			captureDigest: 'a'.repeat(64),
		};
		const context = { ...c, operationId: shadowOperationId(c) },
			metrics = { latencyMs: 10, costMicros: 10, tokens: 1, jsonValid: true, qualityBps: 9000 };
		const receipt: ShadowReceipt = {
			...context,
			signerKeyId: 'fixture',
			outputDigest: 'c'.repeat(64),
			metrics,
			policy: 'deny-external-writes',
			credentials: 'stub-only',
			externalWrites: 0,
			blockedWrites: 1,
		};
		const signature = signShadowReceipt(receipt, keys.privateKey);
		expect(() => verifyShadowReceipt(receipt, context, signature, keys.publicKey)).not.toThrow();
		expect(() =>
			verifyShadowReceipt(
				{ ...receipt, metrics: { ...metrics, costMicros: 0 } },
				context,
				signature,
				keys.publicKey,
			),
		).toThrow();
		expect(() =>
			verifyShadowReceipt(receipt, { ...context, tenantId: 'other' }, signature, keys.publicKey),
		).toThrow();
		const pairs = Array.from({ length: 1000 }, (_, i) => ({
			eventId: 'event-' + i,
			baseline: { ...metrics, costMicros: 20 },
			candidate: metrics,
			externalWrites: 0,
			blockedWrites: 1,
			receiptDigest: 'd'.repeat(64),
		}));
		expect(aggregateShadowPairs(pairs, 9500)).toMatchObject({
			sampleCount: 1000,
			passRateBps: 10000,
			promotionEligible: true,
			baselineCostMicros: 20000,
			candidateCostMicros: 10000,
			blockedWrites: 1000,
		});
		expect(() => aggregateShadowPairs(pairs.slice(1), 9500)).toThrow();
		expect(() => aggregateShadowPairs([...pairs.slice(1), pairs[1]], 9500)).toThrow();
		expect(
			aggregateShadowPairs([{ ...pairs[0], externalWrites: 1 }, ...pairs.slice(1)], 9500)
				.promotionEligible,
		).toBe(false);
		expect(
			aggregateShadowPairs(
				pairs.map((x) => ({ ...x, candidate: { ...metrics, qualityBps: 8000 } })),
				9500,
			).promotionEligible,
		).toBe(false);
	});
});
