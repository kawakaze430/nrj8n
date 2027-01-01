import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-9/features/r03-f43-capability-credentials';

import { generateKeyPairSync } from 'node:crypto';
import {
	CAPABILITY_AUDIENCE,
	signStepCapabilityToken,
	verifyStepCapabilityToken,
} from '../../../prod-batch-9/features/r03-f43-capability-token';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F43 (capability-credentials) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000014300-CreateNrj8nR03F43Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_step_capability_tokens_f43');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-9/features/r03-f43-capability-credentials.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F43 signed scope-bound capability', () => {
	it('rejects expiry, adjacent node, credential, action and digest changes', () => {
		const keys = generateKeyPairSync('ed25519'),
			now = Date.now();
		const context = {
			tenantId: 'tenant',
			actorId: 'actor',
			workflowId: 'workflow',
			executionId: 'execution',
			stepId: 'step',
			nodeId: 'node',
			credentialRef: 'credential',
			action: 'stripe:read_only',
			inputDigest: 'a'.repeat(64),
		};
		const claims = {
			...context,
			audience: CAPABILITY_AUDIENCE,
			version: 1 as const,
			jti: 'b'.repeat(64),
			issuedAtMs: now,
			expiresAtMs: now + 1000,
			vaultKeyId: 'vault',
			policyRevision: 'rev',
			signerKeyId: 'signer',
		};
		const token = signStepCapabilityToken(claims, keys.privateKey);
		expect(verifyStepCapabilityToken(token, context, now, keys.publicKey)).toEqual(claims);
		for (const changed of [
			{ ...context, nodeId: 'adjacent' },
			{ ...context, action: 'gmail:draft_only' },
			{ ...context, credentialRef: 'other' },
			{ ...context, inputDigest: 'c'.repeat(64) },
		])
			expect(() => verifyStepCapabilityToken(token, changed, now, keys.publicKey)).toThrow();
		expect(() => verifyStepCapabilityToken(token, context, now + 1000, keys.publicKey)).toThrow();
	});
});
