import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-3/features/r03-f11-telemetry-metering';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F11 (telemetry-metering) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000011100-CreateNrj8nR03F11Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_telemetry_metering_f11');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-3/features/r03-f11-telemetry-metering.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F11 signed measured usage evidence', () => {
	const now = Date.now(),
		expected = { tenantId: 'tenant', source: 'r38-ai' as const, eventId: 'event' };
	const event: FeatureModule.UsageEvidence = {
		...expected,
		workflowId: 'work',
		executionId: 'exec',
		traceId: 'a'.repeat(32),
		spanId: 'b'.repeat(16),
		spanName: 'llm.invoke',
		severity: 'info',
		unitKind: 'tokens',
		units: 1234,
		billable: true,
		startedAtMs: now - 50,
		endedAtMs: now,
		errorCode: null,
		attributes: { cachedTokens: 500, cacheHit: true },
	};
	it('verifies measured signed source identity and ignores arbitrary extras', () => {
		const keys = generateKeyPairSync('ed25519');
		const signed = {
			evidence: event,
			keyId: 'fixture',
			signatureHex: sign(null, FeatureModule.usageSigningBytes(event), keys.privateKey).toString(
				'hex',
			),
		};
		const result = FeatureModule.verifyUsageEvidence(signed, keys.publicKey, expected, now);
		expect(result).toMatchObject({ durationMs: 50, event: { units: 1234, billable: true } });
		expect(() =>
			FeatureModule.verifyUsageEvidence(
				{ ...signed, evidence: { ...event, units: 999 } },
				keys.publicKey,
				expected,
				now,
			),
		).toThrow();
		expect(() =>
			FeatureModule.verifyUsageEvidence(
				signed,
				keys.publicKey,
				{ ...expected, tenantId: 'other' },
				now,
			),
		).toThrow();
		expect(
			FeatureModule.CreateTelemetryEventSchema.safeParse({ ...expected, meteredUnits: 999 })
				.success,
		).toBe(false);
	});
	it('keeps all error, high-duration and measured usage anomaly directives; tail candidates remain eligible', () => {
		const policy = {
			headPermille: 0,
			highLatencyMs: 100,
			highUnits: { exec: 10, tokens: 2000, api_call: 10, bytes: 100000 },
		};
		expect(FeatureModule.usageSamplingDirective(event, policy)).toMatchObject({
			decision: 'tail_candidate',
			reason: 'tail_pending',
		});
		expect(
			FeatureModule.usageSamplingDirective(
				{ ...event, severity: 'error', errorCode: 'ERROR' },
				policy,
			),
		).toMatchObject({ decision: 'keep', reason: 'error' });
		expect(
			FeatureModule.usageSamplingDirective({ ...event, startedAtMs: now - 100 }, policy),
		).toMatchObject({ decision: 'keep', reason: 'latency' });
		expect(FeatureModule.usageSamplingDirective({ ...event, units: 2000 }, policy)).toMatchObject({
			decision: 'keep',
			reason: 'usage_anomaly',
		});
		expect(
			FeatureModule.usageSamplingDirective(event, { ...policy, headPermille: 1000 }),
		).toMatchObject({ decision: 'keep', reason: 'head_sample' });
		expect(() =>
			FeatureModule.usageSamplingDirective(event, { ...policy, headPermille: 1001 }),
		).toThrow();
	});
	it('reverifies historical signature without admitting stale billing facts as new', () => {
		const key = generateKeyPairSync('ed25519'),
			old = { ...event, startedAtMs: now - 100 * 86400000 - 50, endedAtMs: now - 100 * 86400000 };
		const signed = {
			evidence: old,
			keyId: 'history',
			signatureHex: sign(null, FeatureModule.usageSigningBytes(old), key.privateKey).toString(
				'hex',
			),
		};
		expect(() => FeatureModule.verifyUsageEvidence(signed, key.publicKey, expected, now)).toThrow();
		expect(
			FeatureModule.verifyStoredUsageEvidence(signed, key.publicKey, expected, now).event.units,
		).toBe(old.units);
		expect(() =>
			FeatureModule.verifyStoredUsageEvidence(
				{ ...signed, evidence: { ...old, units: 1 } },
				key.publicKey,
				expected,
				now,
			),
		).toThrow();
	});
	it('rejects invalid trace, unit kind, private attributes and fake span names', () => {
		expect(() => FeatureModule.normalizeUsage({ ...event, traceId: '0'.repeat(32) })).toThrow();
		expect(() => FeatureModule.normalizeUsage({ ...event, unitKind: 'bytes' })).toThrow();
		expect(() =>
			FeatureModule.normalizeUsage({ ...event, attributes: { prompt: 'private' } }),
		).toThrow();
		expect(() => FeatureModule.normalizeUsage({ ...event, spanName: 'arbitrary' })).toThrow();
	});
});
