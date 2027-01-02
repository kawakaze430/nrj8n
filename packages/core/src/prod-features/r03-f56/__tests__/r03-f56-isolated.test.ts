import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-12/features/r03-f56-dlp-redaction';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F56 (dlp-redaction) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000015600-CreateNrj8nR03F56Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_dlp_redaction_pipes_f56');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-12/features/r03-f56-dlp-redaction.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F56 deterministic overlap and authenticated vault values', () => {
	it('redacts overlapping secret and PII ranges without touching token markers', () => {
		const text =
			'fixture 000-12-3456 4111 1111 1111 1111 demo@example.test MRN-123456 authorization: Bearer ABCDEFGHIJKLMNOP';
		const ranges = FeatureModule.mergeDlpSpans(text, FeatureModule.deterministicSpans(text));
		const result = FeatureModule.applyDlpRanges(text, ranges, null);
		for (const value of [
			'000-12-3456',
			'4111 1111 1111 1111',
			'demo@example.test',
			'MRN-123456',
			'ABCDEFGHIJKLMNOP',
		])
			expect(result.sanitized).not.toContain(value);
		expect(FeatureModule.passesLuhn('4111-1111-1111-1111')).toBe(true);
		expect(FeatureModule.passesLuhn('4111-1111-1111-1112')).toBe(false);
		expect(
			FeatureModule.mergeDlpSpans('abcdef', [
				{ start: 0, end: 3, type: 'phi' },
				{ start: 2, end: 6, type: 'person' },
			]),
		).toEqual([{ start: 0, end: 6, types: ['person', 'phi'] }]);
		expect(FeatureModule.unsafeEncoding('abc\u200b@example.test')).toBe(true);
		expect(FeatureModule.unsafeEncoding('[[NRJ8N_VAULT:fake]]')).toBe(true);
		expect(() =>
			FeatureModule.mergeDlpSpans('a🙂b', [{ start: 1, end: 2, type: 'person' }]),
		).toThrow();
		const tokenized = FeatureModule.applyDlpRanges(
			text,
			ranges,
			() => `[[NRJ8N_VAULT:${randomUUID()}]]`,
		);
		expect(tokenized.sanitized).not.toContain('demo@example.test');
	});
	it('does not skip a valid PAN after a preceding rejected numeric candidate', () => {
		for (const prefix of ['000-12-3456 ', '12345 ', '000 12 3456 ', '987654321 ']) {
			const text = prefix + '4111 1111 1111 1111 1234';
			const ranges = FeatureModule.mergeDlpSpans(text, FeatureModule.deterministicSpans(text));
			expect(FeatureModule.applyDlpRanges(text, ranges, null).sanitized).not.toContain(
				'4111 1111 1111 1111',
			);
		}
		const invalid = FeatureModule.deterministicSpans('4111 1111 1111 1112');
		expect(invalid.some((range) => range.type === 'credit_card')).toBe(false);
	});
	it('binds encrypted data to exact tenant/workflow/destination/run/item and TTL', () => {
		const now = Date.now(),
			value = Buffer.from('synthetic-fixture'),
			key = { id: 'key-v1', key: randomBytes(32) };
		const binding = {
			tenantId: 'tenant',
			workflowId: 'work',
			destinationType: 'r38_llm',
			runId: 'run',
			itemId: 'item',
			expiresAtMs: now + 1000,
		};
		const sealed = FeatureModule.sealDlpValue(value, key, binding);
		expect(FeatureModule.openDlpValue(sealed, key, binding, now)).toEqual(value);
		for (const change of [
			{ tenantId: 'other' },
			{ workflowId: 'other' },
			{ destinationType: 'other' },
			{ runId: 'other' },
			{ itemId: 'other' },
		])
			expect(() =>
				FeatureModule.openDlpValue(sealed, key, { ...binding, ...change }, now),
			).toThrow();
		expect(() => FeatureModule.openDlpValue(sealed, key, binding, now + 1000)).toThrow();
		expect(() =>
			FeatureModule.openDlpValue({ ...sealed, tagHex: '00'.repeat(16) }, key, binding, now),
		).toThrow();
	});
});
