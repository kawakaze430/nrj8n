import { createHash, randomBytes, randomUUID } from 'node:crypto';
import {
	computeTenantShard,
	partitionMonth,
	recordMonth,
	decodeStorageCiphertext,
	storageDigest,
	encodeStorageManifest,
	verifyStorageManifest,
	type BackupManifest,
} from '../../../prod-batch-4/features/r03-f17-storage-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-4/features/r03-f17-storage-partitioning';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F17 (storage-partitioning) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000011700-CreateNrj8nR03F17Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_storage_partition_catalog_f17');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-4/features/r03-f17-storage-partitioning.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F17 deterministic physical routing and exact backup manifest', () => {
	it('matches first-four-byte SHA routing, rejects unsafe month values, and verifies complete ciphertext contents', () => {
		const perShard = new Map<number, number>();
		for (let i = 0; i < 1000; i++) {
			const id = 'tenant-' + i,
				actual = computeTenantShard(id);
			expect(actual).toBe(createHash('sha256').update(id).digest().readUInt32BE(0) % 16);
			perShard.set(actual, (perShard.get(actual) ?? 0) + 1);
		}
		expect(perShard.size).toBe(16);
		expect(partitionMonth('2027-12-01')).toEqual({
			start: '2027-12-01',
			end: '2028-01-01',
			label: '202712',
		});
		expect(recordMonth('2028-02-29T00:00:00.000Z')).toBe('2028-02-01');
		for (const invalid of [
			'2027-13-01',
			'2027-01-31',
			'2027-01-01;DROP',
			'2027-1-01',
			'2027-01-01Z',
		])
			expect(() => partitionMonth(invalid)).toThrow();
		for (const invalid of ['', '%%%', 'a', 'YQ=', 'A'.repeat(87383)])
			expect(() => decodeStorageCiphertext(invalid)).toThrow();
		for (let i = 0; i < 100; i++) {
			const ciphertext = randomBytes(32),
				scope = {
					tenantId: 'tenant-' + i,
					datasetId: randomUUID(),
					month: '2027-01-01',
					since: '2027-01-01T00:00:00.000Z',
					before: '2027-02-01T00:00:00.000Z',
				};
			const row = {
				id: randomUUID(),
				occurredAt: '2027-01-01T10:00:00.000Z',
				keyRef: 'key-1',
				ciphertext: ciphertext.toString('base64url'),
				digest: storageDigest(ciphertext),
			};
			const manifest: BackupManifest = { version: 1, ...scope, records: [row] };
			const bytes = encodeStorageManifest(manifest),
				digest = storageDigest(bytes);
			expect(verifyStorageManifest(bytes, digest, scope)).toEqual(manifest);
			expect(() => verifyStorageManifest(bytes, digest, { ...scope, tenantId: 'other' })).toThrow();
			expect(() =>
				verifyStorageManifest(Buffer.concat([bytes, Buffer.from('x')]), digest, scope),
			).toThrow();
			expect(() => encodeStorageManifest({ ...manifest, records: [row, row] })).toThrow();
			expect(() =>
				encodeStorageManifest({ ...manifest, records: [{ ...row, digest: 'bad' }] }),
			).toThrow();
			expect(() =>
				encodeStorageManifest({
					...manifest,
					records: [{ ...row, occurredAt: '2027-02-01T00:00:00.000Z' }],
				}),
			).toThrow();
		}
	});
});
