import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-4/features/r03-f20-stripe-billing';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F20 (stripe-billing) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000012000-CreateNrj8nR03F20Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_stripe_billing_metering_f20');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-4/features/r03-f20-stripe-billing.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('R03-F20 strict actual provider boundaries', () => {
	it('rejects caller controlled cost and paid status', () => {
		expect(
			FeatureModule.CreateBillingMeterSchema.safeParse({
				subscriptionId: 'sub_fixture',
				usageSource: 'r38',
				usageEventId: 'event-1',
				meteredUnits: 45,
			}).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateBillingMeterSchema.safeParse({ action: 'reconcile', status: 'paid' })
				.success,
		).toBe(false);
		expect(FeatureModule.previewMeterMinorUnits(1_000_000_000_000, 100_000_000)).toBe(
			'100000000000000000000',
		);
	});
	it('rejects unsigned and old webhook headers', () => {
		expect(
			FeatureModule.verifyStripeWebhookSignature(
				Buffer.from('fixture'),
				'bad',
				['whsec_fixture_only_not_real'],
				1000,
			),
		).toBe(false);
	});
});
