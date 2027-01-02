import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-2/features/r03-f06-queue-mode';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F06 (queue-mode) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000010600-CreateNrj8nR03F06Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_core_f06_state_f06');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-2/features/r03-f06-queue-mode.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F06 deterministic scale decision', () => {
	const policy = {
		minWorkers: 1,
		maxWorkers: 20,
		targetJobsPerWorker: 25,
		scaleUpStep: 5,
		scaleDownStep: 2,
		cooldownMs: 60_000,
		telemetryMaxAgeMs: 10_000,
		memoryCeilingMb: 512,
	};
	const now = 100_000;
	const telemetry = {
		observedAtMs: now,
		queueDepth: 250,
		inFlightJobs: 0,
		readyWorkers: 2,
		busyWorkers: 2,
		observedQueryMemoryMb: 360,
	};
	const decide = (
		overrides: Partial<typeof telemetry> = {},
		last: number | null = null,
		cap = 20,
	) => FeatureModule.computeScaleDecision(policy, { ...telemetry, ...overrides }, now, last, cap);
	it('uses actual queue and in-flight jobs and bounds scale-up', () => {
		expect(decide()).toMatchObject({
			desiredWorkers: 7,
			reason: 'scale_up',
			memoryPressure: false,
		});
		expect(decide({ queueDepth: 0, inFlightJobs: 200 })).toMatchObject({ desiredWorkers: 7 });
		expect(decide({}, null, 3)).toMatchObject({ desiredWorkers: 3 });
	});
	it('does not interrupt busy workers; respects cooldown and authorized capacity', () => {
		expect(decide({ queueDepth: 0, readyWorkers: 8, busyWorkers: 5 })).toMatchObject({
			desiredWorkers: 6,
		});
		expect(decide({ queueDepth: 0, readyWorkers: 8, busyWorkers: 5 }, now - 10)).toMatchObject({
			desiredWorkers: null,
			reason: 'cooldown',
		});
		expect(decide({ readyWorkers: 8, busyWorkers: 5 }, null, 4)).toMatchObject({
			desiredWorkers: null,
			reason: 'capacity_conflict',
		});
	});
	it('rejects malformed and stale telemetry; measures memory with actual sampled values', () => {
		expect(decide({ observedAtMs: now - 10_001 })).toMatchObject({
			desiredWorkers: null,
			reason: 'stale_telemetry',
		});
		expect(decide({ observedAtMs: now + 1 })).toMatchObject({
			desiredWorkers: null,
			reason: 'stale_telemetry',
		});
		expect(decide({ observedQueryMemoryMb: 800 })).toMatchObject({ memoryPressure: true });
		expect(decide({ observedQueryMemoryMb: null })).toMatchObject({ memoryPressure: null });
		expect(() => decide({ queueDepth: -1 })).toThrow();
		expect(() => decide({ busyWorkers: 3 })).toThrow();
		expect(() =>
			FeatureModule.computeScaleDecision({ ...policy, minWorkers: 21 }, telemetry, now, null, 20),
		).toThrow();
	});
	it('does not accept client-supplied telemetry or status', () => {
		expect(
			FeatureModule.CreateAutoscalingPolicySchema.safeParse({
				queueName: 'test',
				currentQueueDepth: 999,
			}).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateAutoscalingPolicySchema.safeParse({
				version: 1,
				paused: false,
				status: 'scaling_up',
			}).success,
		).toBe(false);
	});
});
