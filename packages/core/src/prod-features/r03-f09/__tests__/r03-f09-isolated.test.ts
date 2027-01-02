import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-2/features/r03-f09-authzed-rebac';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F09 (authzed-rebac) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000010900-CreateNrj8nR03F09Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_reliability_incidents_f09');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-2/features/r03-f09-authzed-rebac.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F09 fail-closed tenant permission checks', () => {
	const principal = { tenantId: 'tenant-a', actorId: 'actor' },
		target = { resourceType: 'workflow', resourceId: 'workflow-a', relation: 'read' };
	it('namespaces both sides and rejects arbitrary subjects or fake tokens', () => {
		const request = FeatureModule.buildScopedRebacRequest(principal, target);
		const other = FeatureModule.buildScopedRebacRequest(
			{ ...principal, tenantId: 'tenant-b' },
			target,
		);
		expect(request.resourceId).not.toBe(other.resourceId);
		expect(request.subjectId).not.toBe(other.subjectId);
		expect(request.resourceId).toBe('dGVuYW50LWE/d29ya2Zsb3ctYQ');
		expect(request.subjectId).toBe('dGVuYW50LWE/YWN0b3I');
		expect(request.resourceId).toMatch(/^[A-Za-z0-9_/-]+$/);
		expect(
			FeatureModule.RebacTargetSchema.safeParse({ ...target, subjectId: 'other' }).success,
		).toBe(false);
		expect(
			FeatureModule.CreateRebacPolicySchema.safeParse({
				...target,
				subjectId: 'actor',
				effect: 'allow',
				zedToken: 'fake',
			}).success,
		).toBe(false);
	});
	it('allows only a fully consistent matching provider receipt, never a cached local allow', async () => {
		const remote: FeatureModule.RemoteRebacCheckFn = async (request) =>
			await Promise.resolve({ request, permission: 'HAS_PERMISSION', zedToken: 'fixture-token' });
		expect(await FeatureModule.evaluateRebac(principal, target, 'allow', remote)).toMatchObject({
			decision: 'ALLOW',
		});
		expect(await FeatureModule.evaluateRebac(principal, target, 'allow', null)).toMatchObject({
			decision: 'DENY',
			degradedFallbackUsed: true,
		});
		expect(await FeatureModule.evaluateRebac(principal, target, 'deny', remote)).toMatchObject({
			decision: 'DENY',
		});
		const outage: FeatureModule.RemoteRebacCheckFn = async () => {
			throw new Error('outage');
		};
		expect(await FeatureModule.evaluateRebac(principal, target, 'allow', outage)).toMatchObject({
			decision: 'DENY',
			reason: 'remote_unavailable',
		});
		const mismatched: FeatureModule.RemoteRebacCheckFn = async (request) =>
			await Promise.resolve({
				request: { ...request, tenantId: 'other' },
				permission: 'HAS_PERMISSION',
				zedToken: 'fixture',
			});
		expect(await FeatureModule.evaluateRebac(principal, target, 'allow', mismatched)).toMatchObject(
			{ decision: 'DENY', reason: 'invalid_receipt' },
		);
	});
});
