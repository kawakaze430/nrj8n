import { generateKeyPairSync } from 'node:crypto';
import {
	regionalQueueName,
	regionDigest,
	verifyRegionalPlacement,
	verifyRegionalAccess,
	signResidencyAudit,
	verifyResidencyAudit,
	type RegionalPlacement,
	type ResidencyAuditReceipt,
} from '../../../prod-batch-13/features/r03-f61-residency-guard';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-13/features/r03-f61-region-pinning';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F61 (region-pinning) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000016100-CreateNrj8nR03F61Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_region_residency_pins_f61');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-13/features/r03-f61-region-pinning.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F61 verified regional placement and egress evidence', () => {
	it('denies mixed inventory, cross-region access and unverified byte evidence', () => {
		const p: RegionalPlacement = {
			tenantId: 'tenant',
			workspaceId: 'workspace',
			region: 'eu',
			inventoryRevision: 'inv',
			workerPoolRef: 'pool',
			workerRegion: 'eu',
			journalRef: 'journal',
			journalRegion: 'eu',
			temporaryStoreRef: 'temp',
			temporaryRegion: 'eu',
			kmsKeyRef: 'key',
			kmsRegion: 'eu',
			queueRef: 'queue',
			queueRegion: 'eu',
			networkPolicy: 'deny-cross-region',
		};
		expect(verifyRegionalPlacement(p, 'tenant', 'workspace', 'eu')).toEqual(p);
		expect(() =>
			verifyRegionalPlacement({ ...p, kmsRegion: 'us' }, 'tenant', 'workspace', 'eu'),
		).toThrow();
		expect(regionalQueueName('tenant', 'workspace', 'eu')).not.toBe(
			regionalQueueName('tenant', 'workspace', 'in'),
		);
		const worker = {
				tenantId: 'tenant',
				workerId: 'worker',
				region: 'eu' as const,
				poolRef: 'pool',
				attested: true,
			},
			resource = {
				tenantId: 'tenant',
				workspaceId: 'workspace',
				region: 'eu' as const,
				kind: 'journal' as const,
				resourceRef: 'journal',
				allowed: true,
			};
		expect(verifyRegionalAccess(p, worker, resource, 'journal', 'journal', 'input')).toMatchObject({
			region: 'eu',
		});
		expect(() =>
			verifyRegionalAccess(p, worker, { ...resource, region: 'in' }, 'journal', 'journal', 'input'),
		).toThrow();
		const keys = generateKeyPairSync('ed25519'),
			b = {
				tenantId: 'tenant',
				workspaceId: 'workspace',
				executionId: 'run',
				policyGeneration: 1,
				placementDigest: regionDigest(p),
				region: 'eu' as const,
			};
		const r: ResidencyAuditReceipt = {
			...b,
			keyId: 'monitor',
			receiptId: 'receipt',
			finished: true,
			completeCoverage: true,
			bytesByRegion: { us: 0, eu: 100, in: 0, unknown: 0 },
			observedBytes: 100,
		};
		expect(
			verifyResidencyAudit(r, b, signResidencyAudit(r, keys.privateKey), keys.publicKey),
		).toMatchObject({ verifiedPinned: true, crossBorderBytes: 0 });
		const mixed = { ...r, bytesByRegion: { us: 1, eu: 99, in: 0, unknown: 0 } };
		expect(
			verifyResidencyAudit(mixed, b, signResidencyAudit(mixed, keys.privateKey), keys.publicKey),
		).toMatchObject({ verifiedPinned: false, crossBorderBytes: 1 });
		expect(() =>
			verifyResidencyAudit(mixed, b, signResidencyAudit(r, keys.privateKey), keys.publicKey),
		).toThrow();
	});
});
