import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-15/features/r03-f74-erp-ledger-sync';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F74 (erp-ledger-sync) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017400-CreateNrj8nR03F74Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_erp_ledger_sync_f74');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-15/features/r03-f74-erp-ledger-sync.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F74 penny-exact journal and canonical operation evidence', () => {
	it('balances 10,000 distinct generated invoice amounts and stable operation identities without floating point', () => {
		const origin = {
				system: 'stripe' as const,
				connectionRef: 'stripe-fixture',
				documentId: 'one',
			},
			target = { system: 'xero' as const, connectionRef: 'xero-fixture', ledgerRef: 'ledger' };
		const ids = new Set<string>();
		let total = 0n;
		for (let i = 0; i < 10000; i++) {
			const minor = BigInt((i * 7919) % 100000009) + 1n,
				amount = FeatureModule.formatDecimalMinor(minor.toString(), 2);
			const lines = [
				{ accountCode: 'bank', debit: amount, credit: '0' },
				{ accountCode: 'sales', debit: '0', credit: amount },
			];
			const journal = FeatureModule.normalizeJournal('USD', 2, lines);
			expect(journal.totalMinor).toBe(minor.toString());
			expect(FeatureModule.normalizeJournal('USD', 2, [...lines].reverse()).digest).toBe(
				journal.digest,
			);
			expect(FeatureModule.parseDecimalMinor(amount, 2)).toBe(minor);
			const identity = { ...origin, documentId: 'invoice-' + i },
				id = FeatureModule.canonicalJournalOperation('tenant', identity, target);
			expect(ids.has(id)).toBe(false);
			ids.add(id);
			expect(FeatureModule.canonicalJournalOperation('tenant', identity, target)).toBe(id);
			total += minor;
		}
		expect(ids.size).toBe(10000);
		expect(total).toBe(395910415000n);
	}, 30000);
	it('rejects imprecise, unbalanced, mixed and caller supplied financial values', () => {
		for (const invalid of [1.2, '1e2', '01.00', '1.001', '-1.00', '90000000000000000.01'])
			expect(() => FeatureModule.parseDecimalMinor(invalid, 2)).toThrow();
		expect(FeatureModule.parseDecimalMinor('90000000000000000.00', 2)).toBe(9000000000000000000n);
		expect(() =>
			FeatureModule.normalizeJournal('USD', 2, [
				{ accountCode: 'bank', debit: '10.00', credit: '0' },
				{ accountCode: 'sales', debit: '0', credit: '9.99' },
			]),
		).toThrow();
		expect(
			FeatureModule.UpdateErpLedgerSyncSchema.safeParse({ version: 1, syncStatus: 'posted' })
				.success,
		).toBe(false);
	});
});
