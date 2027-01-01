import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-9/features/r03-f44-runaway-breaker';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F44 (runaway-breaker) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000014400-CreateNrj8nR03F44Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_runaway_circuit_breakers_f44');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-9/features/r03-f44-runaway-breaker.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F44 pre-step runtime ceilings and verified halt receipts', () => {
	const limits = {
		maxSteps: 3,
		maxDepth: 2,
		maxWallClockMs: 1000,
		maxSpendMicros: 100,
		maxTokens: 1000,
	};
	const counters = {
		steps: 2,
		spentMicros: 40,
		reservedMicros: 40,
		usedTokens: 300,
		reservedTokens: 500,
	};
	const budget = {
		spentMicros: 500,
		reservedMicros: 400,
		usedTokens: 500,
		reservedTokens: 400,
		limitMicros: 1000,
		limitTokens: 1100,
	};
	const now = Date.now(),
		quote: FeatureModule.StepQuote = {
			tenantId: 'tenant',
			executionId: 'exec',
			stepId: 'step',
			scopeDigest: 'a'.repeat(64),
			depth: 2,
			maxSpendMicros: 20,
			maxTokens: 200,
			maxDurationMs: 100,
		};
	it('admits only within all ceilings, including real deadline and pending reservations', () => {
		expect(
			FeatureModule.evaluateAdmission(
				limits,
				counters,
				budget,
				quote,
				now,
				now + 100,
				'monitoring',
			),
		).toMatchObject({ allowed: true });
		expect(
			FeatureModule.evaluateAdmission(
				limits,
				{ ...counters, steps: 3 },
				budget,
				quote,
				now,
				now + 100,
				'monitoring',
			),
		).toMatchObject({ reason: 'step_ceiling' });
		expect(
			FeatureModule.evaluateAdmission(
				limits,
				counters,
				budget,
				{ ...quote, maxSpendMicros: 21 },
				now,
				now + 100,
				'monitoring',
			),
		).toMatchObject({ reason: 'execution_spend_ceiling' });
		expect(
			FeatureModule.evaluateAdmission(
				limits,
				counters,
				budget,
				{ ...quote, maxTokens: 201 },
				now,
				now + 100,
				'monitoring',
			),
		).toMatchObject({ reason: 'execution_token_ceiling' });
		expect(
			FeatureModule.evaluateAdmission(limits, counters, budget, quote, now, now + 99, 'monitoring'),
		).toMatchObject({ reason: 'wall_clock_ceiling' });
		expect(
			FeatureModule.evaluateAdmission(
				limits,
				counters,
				{ ...budget, limitMicros: 919 },
				quote,
				now,
				now + 100,
				'monitoring',
			),
		).toMatchObject({ reason: 'tenant_spend_ceiling' });
		expect(
			FeatureModule.CreateRunawayBreakerSchema.safeParse({
				executionId: 'exec',
				currentSpendUsd: 0,
			}).success,
		).toBe(false);
	});
	it('records actual overspend and actual halt latency instead of hardcoded zero/success', () => {
		const step: FeatureModule.StepReceipt = {
			tenantId: 'tenant',
			executionId: 'exec',
			stepId: 'step',
			admissionId: 'permit',
			scopeDigest: quote.scopeDigest,
			receiptId: 'receipt',
			actualSpendMicros: 30,
			actualTokens: 210,
			finishedAtMs: now + 101,
		};
		expect(
			FeatureModule.verifyStepReceipt(quote, 'permit', now, now + 100, step, now + 101),
		).toMatchObject({ overReservedMicros: 10, overReservedTokens: 10, overWallClock: true });
		const halt: FeatureModule.HaltReceipt = {
			tenantId: 'tenant',
			executionId: 'exec',
			tripId: 'trip',
			receiptId: 'stop',
			engineStopped: true,
			stoppedAtMs: now + 70,
			alertDelivered: false,
			alertReceiptId: null,
		};
		expect(
			FeatureModule.verifyHaltReceipt('tenant', 'exec', 'trip', now, halt, now + 80),
		).toMatchObject({ haltLatencyMs: 70, haltUnder50ms: false, alertDelivered: false });
		expect(() =>
			FeatureModule.verifyHaltReceipt(
				'tenant',
				'exec',
				'trip',
				now,
				{ ...halt, alertDelivered: true },
				now + 80,
			),
		).toThrow();
		expect(() => FeatureModule.formatRunawaySseFrame('bad\nheader', {})).toThrow();
	});
});
