import { generateKeyPairSync } from 'node:crypto';
import {
	mapScimGroupsToRebacTuples,
	appendImmutableAuditEntry,
	verifyAuditChainIntegrity,
	SCIM_GENESIS,
	scimDigest,
	signScimSyncReceipt,
	verifyScimSyncReceipt,
	type ScimSyncReceipt,
} from '../../../prod-batch-6/features/r03-f27-scim-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-6/features/r03-f27-sso-scim-audit';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F27 (sso-scim-audit) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000012700-CreateNrj8nR03F27Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_enterprise_scim_sync_f27');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-6/features/r03-f27-sso-scim-audit.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F27 directory mapping and signed immutable evidence', () => {
	it('deduplicates, removes inactive/unknown members, rejects privilege mapping and verifies a complete hash chain', () => {
		const groups = [
				{ groupId: 'team', memberExternalIds: ['a', 'b', 'unknown'] },
				{ groupId: 'another', memberExternalIds: ['a'] },
			],
			members = [
				{ externalId: 'a', userId: 'user-a', active: true },
				{ externalId: 'b', userId: 'user-b', active: false },
			];
		const tuples = mapScimGroupsToRebacTuples('tenant', groups, members, [
			{ groupId: 'team', role: 'viewer' },
			{ groupId: 'another', role: 'viewer' },
		]);
		expect(tuples).toEqual([
			{ object: 'tenant:tenant', relation: 'viewer', subject: 'user:user-a' },
		]);
		expect(() =>
			mapScimGroupsToRebacTuples('tenant', groups, members, [
				{ groupId: 'team', role: 'admin' as never },
			]),
		).toThrow();
		const a = appendImmutableAuditEntry({
			tenantId: 'tenant',
			connectionId: 'directory',
			sequence: 1,
			action: 'scim.snapshot',
			actorId: 'owner',
			timestampMs: 1,
			detailsDigest: scimDigest(tuples),
			previousHash: SCIM_GENESIS,
		});
		const b = appendImmutableAuditEntry({
			tenantId: 'tenant',
			connectionId: 'directory',
			sequence: 2,
			action: 'scim.applied',
			actorId: 'worker',
			timestampMs: 2,
			detailsDigest: scimDigest('receipt'),
			previousHash: a.entryHash,
		});
		expect(verifyAuditChainIntegrity([a, b], 'tenant', 'directory', b.entryHash)).toBe(true);
		expect(
			verifyAuditChainIntegrity(
				[{ ...a, action: 'changed' }, b],
				'tenant',
				'directory',
				b.entryHash,
			),
		).toBe(false);
		const keys = generateKeyPairSync('ed25519'),
			binding = {
				tenantId: 'tenant',
				connectionId: 'directory',
				version: 1,
				expectedAppliedVersion: 0,
				tupleDigest: scimDigest(tuples),
				operationId: 'a'.repeat(64),
			};
		const receipt: ScimSyncReceipt = {
			...binding,
			keyId: 'r22',
			receiptId: 'receipt',
			actualAppliedVersion: 1,
			atomicReplace: true,
			durationMs: 1,
		};
		const signature = signScimSyncReceipt(receipt, keys.privateKey);
		expect(verifyScimSyncReceipt(receipt, binding, signature, keys.publicKey)).toEqual(receipt);
		expect(() =>
			verifyScimSyncReceipt(
				receipt,
				{ ...binding, connectionId: 'other' },
				signature,
				keys.publicKey,
			),
		).toThrow();
	});
});
