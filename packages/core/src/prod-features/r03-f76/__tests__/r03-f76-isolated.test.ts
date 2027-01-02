import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
	matchesMeshReceipt,
	sameMeshAuthorization,
} from '../../../prod-batch-16/features/r03-f76-mesh-scope';
import * as FeatureModule from '../../../prod-batch-16/features/r03-f76-federated-mesh';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F76 (federated-mesh) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000017600-CreateNrj8nR03F76Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_federated_mesh_f76');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-16/features/r03-f76-federated-mesh.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F76 strict rollout input denies fake sync and isolation', () => {
	it('rejects client isolation flags, claimed completion and noncanonical version', () => {
		const input = {
			agencyId: 'agency',
			templateSlug: 'template',
			templateVersion: '1.0.0',
			expectedTemplateDigest: 'a'.repeat(64),
			targetWorkspaceIds: ['client-a'],
		};
		expect(FeatureModule.CreateFederatedMeshSchema.safeParse(input).success).toBe(true);
		expect(
			FeatureModule.CreateFederatedMeshSchema.safeParse({ ...input, enforceR22Isolation: true })
				.success,
		).toBe(false);
		expect(
			FeatureModule.CreateFederatedMeshSchema.safeParse({ ...input, templateVersion: '01.0.0' })
				.success,
		).toBe(false);
		expect(
			FeatureModule.UpdateFederatedMeshSchema.safeParse({
				version: 1,
				meshStatus: 'synced',
				syncedWorkspaceCount: 1,
			}).success,
		).toBe(false);
	});
});

describe('F76 exact tenant/grant/CAS and receipt identity', () => {
	const grant = {
		workspaceId: 'workspace',
		targetTenantId: 'client',
		grantId: 'grant',
		grantVersion: 'v1',
		expectedCurrentVersion: '1.0.0',
		expectedCurrentDigest: 'a'.repeat(64),
		billingAgreementRef: 'billing',
	};
	const artifact = {
		version: '2.0.0',
		artifactDigest: 'b'.repeat(64),
		policyDigest: 'c'.repeat(64),
	};
	it('permits lost-receipt retry of the exact desired artifact but not changed scope or unrelated CAS', () => {
		expect(sameMeshAuthorization(grant, grant, artifact)).toBe(true);
		expect(
			sameMeshAuthorization(
				{
					...grant,
					expectedCurrentVersion: '2.0.0',
					expectedCurrentDigest: artifact.artifactDigest,
				},
				grant,
				artifact,
			),
		).toBe(true);
		expect(sameMeshAuthorization({ ...grant, targetTenantId: 'other' }, grant, artifact)).toBe(
			false,
		);
		expect(sameMeshAuthorization({ ...grant, grantVersion: 'v2' }, grant, artifact)).toBe(false);
		expect(
			sameMeshAuthorization({ ...grant, expectedCurrentDigest: 'd'.repeat(64) }, grant, artifact),
		).toBe(false);
	});
	it('does not accept a receipt from another target, grant, artifact, policy or operation', () => {
		const receipt = {
			operationId: 'one',
			targetTenantId: 'client',
			workspaceId: 'workspace',
			grantId: 'grant',
			grantVersion: 'v1',
			templateVersion: artifact.version,
			artifactDigest: artifact.artifactDigest,
			policyDigest: artifact.policyDigest,
			applied: true,
		};
		expect(matchesMeshReceipt(receipt, 'one', grant, artifact)).toBe(true);
		for (const change of [
			{ targetTenantId: 'other' },
			{ grantVersion: 'v2' },
			{ workspaceId: 'other' },
			{ artifactDigest: 'c'.repeat(64) },
			{ policyDigest: 'a'.repeat(64) },
			{ operationId: 'two' },
			{ applied: false },
		]) {
			expect(matchesMeshReceipt({ ...receipt, ...change }, 'one', grant, artifact)).toBe(false);
		}
	});
});
