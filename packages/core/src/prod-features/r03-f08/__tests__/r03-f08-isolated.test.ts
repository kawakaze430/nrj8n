import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-2/features/r03-f08-replay-debugger';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F08 (replay-debugger) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000010800-CreateNrj8nR03F08Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_core_f08_state_f08');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-2/features/r03-f08-replay-debugger.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F08 preview schema denies fake replay and destructive claims', () => {
	it('requires an immutable execution payload reference and rejects raw payloads', () => {
		const input = {
			workflowId: 'wf',
			executionId: 'execution',
			failureCode: 'timeout',
			originalPayloadRef: 'ref',
			originalPayloadDigest: 'a'.repeat(64),
		};
		expect(FeatureModule.CreateReplayJobSchema.safeParse(input).success).toBe(true);
		expect(
			FeatureModule.CreateReplayJobSchema.safeParse({
				...input,
				originalPayload: { secret: 'raw' },
			}).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateReplayJobSchema.safeParse({
				version: 1,
				action: 'resolve',
				abi: 'nrj8n-json-preview-v1',
				operations: [],
			}).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateReplayJobSchema.safeParse({
				version: 1,
				action: 'preview',
				abi: 'nrj8n-json-preview-v1',
				operations: [],
			}).success,
		).toBe(true);
	});
});
