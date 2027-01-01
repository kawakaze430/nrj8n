import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
	cdcTextDigest,
	normalizeWalLsn,
	normalizeR22AclTags,
	scrubKnownSensitiveText,
	validateCdcCursorPair,
	validateDlpResult,
} from '../../../prod-batch-11/features/r03-f52-cdc-integrity';
import * as FeatureModule from '../../../prod-batch-11/features/r03-f52-cdc-ingestor';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F52 (cdc-ingestor) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000015200-CreateNrj8nR03F52Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_cdc_stream_batches_f52');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-11/features/r03-f52-cdc-ingestor.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F52 CDC source integrity and pre-index DLP boundary', () => {
	it('validates monotonically advancing real WAL LSNs and authority scoped ACL tags', () => {
		expect(normalizeWalLsn('000a/000f').canonical).toBe('A/F');
		expect(validateCdcCursorPair('postgres_wal', '0/FF', '1/0')).toEqual({
			from: '0/FF',
			to: '1/0',
		});
		expect(() => validateCdcCursorPair('postgres_wal', '1/0', '0/FF')).toThrow();
		expect(normalizeR22AclTags(['team:2', 'team:1', 'team:2'])).toEqual(['team:1', 'team:2']);
		expect(() => normalizeR22AclTags([])).toThrow();
		expect(() => normalizeR22AclTags(['*'])).toThrow();
	});
	it('rejects fake batch count, raw samples, client ACL tags and latency/status claims', () => {
		const range = {
			sourceType: 'postgres_wal',
			streamName: 'stream',
			fromCursor: '0/1',
			toCursor: '0/2',
			targets: ['r24_meilisearch'],
		};
		expect(FeatureModule.CreateCdcBatchSchema.safeParse(range).success).toBe(true);
		for (const extra of [
			{ microBatchSize: 500 },
			{ r22AclTags: ['any'] },
			{ sampleDocuments: ['raw'] },
			{ endToEndLatencyMs: 1 },
			{ queuePressurePercent: 1 },
		]) {
			expect(FeatureModule.CreateCdcBatchSchema.safeParse({ ...range, ...extra }).success).toBe(
				false,
			);
		}
		expect(
			FeatureModule.UpdateCdcBatchSchema.safeParse({ streamStatus: 'completed' }).success,
		).toBe(false);
	});
	it('redacts known tokens, cards, secrets and rejects incomplete trusted DLP evidence', () => {
		const secret =
			'alice@example.test ghp_abcdefghijklmnopqrst 4111 1111 1111 1111 password=private-pass';
		const result = scrubKnownSensitiveText(secret);
		expect(result.redactedCount).toBe(4);
		expect(result.text).not.toContain('alice@example.test');
		expect(result.text).not.toContain('ghp_');
		expect(result.text).not.toContain('4111');
		expect(result.text).not.toContain('private-pass');
		expect(() => validateDlpResult(secret, { safe: false })).toThrow();
		const evidence = {
			safe: true,
			policyVersion: 'trusted-policy',
			inputDigest: cdcTextDigest(secret),
			outputDigest: cdcTextDigest(result.text),
			text: result.text,
			redactedCount: 4,
		};
		expect(validateDlpResult(secret, evidence).text).toBe(result.text);
		expect(() =>
			validateDlpResult(secret, { ...evidence, outputDigest: 'a'.repeat(64) }),
		).toThrow();
	});
});
