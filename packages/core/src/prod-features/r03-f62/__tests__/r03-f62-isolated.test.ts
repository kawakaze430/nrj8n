import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-13/features/r03-f62-streaming-iterator';

import { iterateCsv, iterateJsonl } from '../../../prod-batch-13/features/r03-f62-stream-engine';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F62 (streaming-iterator) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000016200-CreateNrj8nR03F62Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_streaming_file_iterators_f62');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-13/features/r03-f62-streaming-iterator.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F62 bounded actual CSV and JSONL streaming', () => {
	async function* source(value: string) {
		const bytes = Buffer.from(value);
		for (let i = 0; i < bytes.length; i++) yield bytes.subarray(i, i + 1);
	}
	it('handles UTF-8 and escaped quotes across one-byte chunks', async () => {
		const rows = [];
		for await (const row of iterateCsv(source('a,b\r\n"Zoë","multi\nline"\r\n"x","a ""b"""')))
			rows.push(row);
		expect(rows).toEqual([
			['a', 'b'],
			['Zoë', 'multi\nline'],
			['x', 'a "b"'],
		]);
		const json = [];
		for await (const row of iterateJsonl(source('{"name":"Zoë"}\r\n{"n":2}\n'))) json.push(row);
		expect(json).toEqual([{ name: 'Zoë' }, { n: 2 }]);
	});
	it('rejects malformed quotes, oversized rows and cancellation', async () => {
		await expect(
			(async () => {
				for await (const row of iterateCsv(source('"unclosed'))) expect(row).toBeDefined();
			})(),
		).rejects.toThrow();
		await expect(
			(async () => {
				for await (const row of iterateCsv(source('x'.repeat(65537)))) expect(row).toBeDefined();
			})(),
		).rejects.toThrow();
		const abort = new AbortController();
		abort.abort();
		await expect(
			(async () => {
				for await (const row of iterateJsonl(source('{"a":1}'), abort.signal))
					expect(row).toBeDefined();
			})(),
		).rejects.toThrow();
	});
});
