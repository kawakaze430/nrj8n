import {
	parseIcuMessage,
	renderIcuMessage,
	resolveTextDirection,
	compileIcuBundle,
	verifyIcuGzip,
} from '../../../prod-batch-7/features/r03-f33-icu';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-7/features/r03-f33-i18n-rtl';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F33 (i18n-rtl) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000013300-CreateNrj8nR03F33Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_i18n_override_bundles_f33');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-7/features/r03-f33-i18n-rtl.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F33 actual ICU grammar and measured compressed bundles', () => {
	it('renders nested choice, plural categories, quoted braces, and script-aware direction', () => {
		const p = parseIcuMessage('{count, plural, =0 {No items} one {# item} other {# items}}');
		expect(renderIcuMessage(p, 'en-US', { count: 0 })).toBe('No items');
		expect(renderIcuMessage(p, 'en-US', { count: 2 })).toBe('2 items');
		const nested = parseIcuMessage(
			'{who, select, user {{count, plural, one {# message} other {# messages}}} other {None}}',
		);
		expect(renderIcuMessage(nested, 'en-US', { who: 'user', count: 4 })).toBe('4 messages');
		expect(renderIcuMessage(parseIcuMessage("don't '{x}' {name}"), 'en-US', { name: 'A' })).toBe(
			"don't {x} A",
		);
		expect(resolveTextDirection('ar-EG')).toBe('rtl');
		expect(resolveTextDirection('he-IL')).toBe('rtl');
		expect(resolveTextDirection('bn-IN')).toBe('ltr');
		for (const bad of [
			'{n,plural,one{x}}',
			'{n,select,other{x}other{y}}',
			'{n,unsupported}',
			'{',
			'}',
			'<script>',
			'{__proto__}',
		])
			expect(() => parseIcuMessage(bad)).toThrow();
	});
	it('compiles only authorized keys and exact argument contracts with deterministic gzip and real fallback', () => {
		const source = {
				'app.title': 'Title',
				'app.items': '{count, plural, one {# item} other {# items}}',
			},
			overrides = { 'app.items': '{count, plural, one {# عنصر} other {# عناصر}}' },
			rev = 'a'.repeat(40);
		const a = compileIcuBundle(source, overrides, 'ar-EG', 'en-US', rev),
			b = compileIcuBundle(source, overrides, 'ar-EG', 'en-US', rev);
		expect(a.digest).toBe(b.digest);
		expect(a.gzippedBytes).toBe(a.compressed.length);
		expect(a.gzippedBytes).toBeLessThan(15360);
		expect(a.bundle.messages['app.title'].effectiveLocale).toBe('en-US');
		expect(a.fallbackCount).toBe(1);
		expect(verifyIcuGzip(a.compressed, a.digest)).toEqual(a.bundle);
		expect(() => verifyIcuGzip(a.compressed, '0'.repeat(64))).toThrow();
		expect(() =>
			compileIcuBundle(source, { 'app.items': '{other}' }, 'ar-EG', 'en-US', rev),
		).toThrow();
		expect(() =>
			compileIcuBundle(source, { 'unknown.key': 'fake' }, 'ar-EG', 'en-US', rev),
		).toThrow();
	});
});
