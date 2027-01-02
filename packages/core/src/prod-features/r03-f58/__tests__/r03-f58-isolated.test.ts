import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-12/features/r03-f58-rate-governor';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F58 (rate-governor) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000015800-CreateNrj8nR03F58Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_distributed_rate_governor_f58');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-12/features/r03-f58-rate-governor.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F58 global quota policy checks', () => {
	const now = Date.now(),
		policy: FeatureModule.GlobalQuotaPolicy = {
			target: 'stripe',
			quotaGroupId: 'shared',
			revision: 1,
			rps: 10,
			maxConcurrency: 50,
			maxQueued: 100,
			startSlackMs: 100,
			agePriorityMs: 1000,
		};
	it('uses trusted stable group and conservative start window', () => {
		const key = randomBytes(32);
		expect(FeatureModule.quotaIdentity(policy, key)).toBe(
			FeatureModule.quotaIdentity({ ...policy, rps: 20 }, key),
		);
		expect(FeatureModule.quotaIdentity(policy, key)).not.toBe(
			FeatureModule.quotaIdentity({ ...policy, quotaGroupId: 'other' }, key),
		);
		expect(
			FeatureModule.decideQuotaAdmission(policy, now, now, 0, false, 9, now - 900, 49, true),
		).toMatchObject({ allowed: true });
		expect(
			FeatureModule.decideQuotaAdmission(policy, now, now, 0, false, 10, now - 900, 49, true),
		).toMatchObject({ reason: 'sliding_window', retryAtMs: now + 200 });
		expect(
			FeatureModule.decideQuotaAdmission(policy, now, now, 0, false, 0, null, 50, true),
		).toMatchObject({ reason: 'concurrency_wait' });
		expect(
			FeatureModule.CreateRateGovernorSchema.safeParse({
				upstreamTarget: 'stripe',
				credentialRef: 'ref',
				requestId: 'req',
				upstreamApiKeyRaw: 'raw-key',
			}).success,
		).toBe(false);
	});
	it('honors Retry-After seconds/date and aging without fabricating completion', () => {
		expect(FeatureModule.retryAfterCooldown('3', now, 1, 0).cooldownUntilMs).toBe(now + 3000);
		const base = Math.floor(now / 1000) * 1000;
		expect(
			FeatureModule.retryAfterCooldown(new Date(base + 5000).toUTCString(), base, 1, 0)
				.cooldownUntilMs,
		).toBe(base + 5000);
		expect(FeatureModule.retryAfterCooldown('99999999999999', now, 1, 0).manualHold).toBe(true);
		expect(FeatureModule.effectivePriority('low', now - 3000, now, 1000)).toBe(0);
		const receipt = FeatureModule.verifyGovernorReceipt(
			{
				tenantId: 'tenant',
				requestId: 'request',
				permitId: 'permit',
				target: 'stripe',
				admittedAtMs: base,
			},
			{
				tenantId: 'tenant',
				requestId: 'request',
				permitId: 'permit',
				target: 'stripe',
				receiptId: 'receipt',
				httpStatus: 429,
				finishedAtMs: base,
				retryAfter: new Date(base + 5000).toUTCString(),
			},
			base,
		);
		expect(FeatureModule.retryAfterCooldown(receipt.retryAfter, base, 1, 0).cooldownUntilMs).toBe(
			base + 5000,
		);
	});
});
