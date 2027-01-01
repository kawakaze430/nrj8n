import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-12/features/r03-f57-dlq-triage';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F57 (dlq-triage) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000015700-CreateNrj8nR03F57Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_dlq_error_triage_f57');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-12/features/r03-f57-dlq-triage.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F57 real failed-execution identity and plan validation', () => {
	const capture = {
		workflowId: 'workflow',
		eventId: 'failure',
		errorCode: '503',
		rootCauseCategory: 'upstream_5xx',
		payloadRef: 'execution-ref',
		payloadChecksum: 'a'.repeat(64),
	};
	it('requires a real immutable payload reference and rejects fabricated aggregate counts', () => {
		expect(FeatureModule.CreateDlqBucketSchema.safeParse(capture).success).toBe(true);
		expect(
			FeatureModule.CreateDlqBucketSchema.safeParse({ ...capture, failedEventCount: 10000 })
				.success,
		).toBe(false);
		expect(
			FeatureModule.CreateDlqBucketSchema.safeParse({ ...capture, payloadChecksum: 'bogus' })
				.success,
		).toBe(false);
		expect(
			FeatureModule.CreateDlqBucketSchema.safeParse({
				...capture,
				samplePayloadJson: '{"secret":"value"}',
			}).success,
		).toBe(false);
	});
	it('requires versioned digest-bound replay instead of accepting a raw patch or status', () => {
		const replay = {
			action: 'patch_and_bulk_replay',
			version: 1,
			replayRps: 20,
			planDigest: 'b'.repeat(64),
		};
		expect(FeatureModule.UpdateDlqBucketSchema.safeParse(replay).success).toBe(true);
		expect(
			FeatureModule.UpdateDlqBucketSchema.safeParse({ ...replay, planDigest: undefined }).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateDlqBucketSchema.safeParse({ ...replay, replayRps: 1001 }).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateDlqBucketSchema.safeParse({ ...replay, patchedPayloadJson: '{}' })
				.success,
		).toBe(false);
		expect(
			FeatureModule.UpdateDlqBucketSchema.safeParse({ ...replay, replayedEventCount: 10000 })
				.success,
		).toBe(false);
	});
});
