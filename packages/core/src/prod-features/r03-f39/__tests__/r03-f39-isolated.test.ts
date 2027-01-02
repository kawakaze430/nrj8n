import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-8/features/r03-f39-standalone-desktop';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F39 (standalone-desktop) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000013900-CreateNrj8nR03F39Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_desktop_sync_state_f39');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-8/features/r03-f39-standalone-desktop.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F39 desktop registration and actual sync protocol', () => {
	it('does not trust claimed keychain, TLS pins, launch latency, RAM or cursor', () => {
		const input = { deviceId: 'device', osTarget: 'windows-11', protocolVersion: 1 };
		expect(FeatureModule.CreateDesktopSyncSchema.safeParse(input).success).toBe(true);
		for (const extra of [
			{ keychainBacked: true },
			{ lastSeq: 50 },
			{ coldLaunchMs: 850 },
			{ idleRamMb: 132 },
			{ tlsPinSha256: 'a'.repeat(64) },
		]) {
			expect(FeatureModule.CreateDesktopSyncSchema.safeParse({ ...input, ...extra }).success).toBe(
				false,
			);
		}
		expect(
			FeatureModule.UpdateDesktopSyncSchema.safeParse({
				protocolVersion: 1,
				deltas: [],
				lastSeq: 1,
			}).success,
		).toBe(false);
	});
});
