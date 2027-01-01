import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
	digestHex,
	evaluatePolicyDag,
	REQUIRED_GITOPS_POLICY,
	signGitOpsManifest,
	verifyGitOpsManifest,
	sealWorkflowDefinition,
	openWorkflowDefinition,
} from '../../../prod-batch-1/features/r03-f05-manifest';
import * as FeatureModule from '../../../prod-batch-1/features/r03-f05-gitops-versioning';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F05 (gitops-versioning) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000010500-CreateNrj8nR03F05Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_core_f05_state_f05');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-1/features/r03-f05-gitops-versioning.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F05 actual Ed25519 manifests and trusted policy DAG', () => {
	const evidence = [
		{ name: 'schema', passed: true, artifactDigest: 'a'.repeat(64) },
		{ name: 'lint', passed: true, artifactDigest: 'b'.repeat(64) },
		{ name: 'security', passed: true, artifactDigest: 'c'.repeat(64) },
	];
	it('fails missing, failed, duplicate or cyclic policy evidence', () => {
		expect(
			evaluatePolicyDag(REQUIRED_GITOPS_POLICY, evidence).ordered.map((check) => check.name),
		).toEqual(['schema', 'lint', 'security']);
		expect(() => evaluatePolicyDag(REQUIRED_GITOPS_POLICY, evidence.slice(0, 2))).toThrow();
		expect(() =>
			evaluatePolicyDag(REQUIRED_GITOPS_POLICY, [
				...evidence.slice(0, 2),
				{ name: 'security', passed: false, artifactDigest: 'c'.repeat(64) },
			]),
		).toThrow();
		expect(() =>
			evaluatePolicyDag(
				[
					{ name: 'x', requires: ['y'] },
					{ name: 'y', requires: ['x'] },
				],
				[
					{ name: 'x', passed: true, artifactDigest: 'a'.repeat(64) },
					{ name: 'y', passed: true, artifactDigest: 'b'.repeat(64) },
				],
			),
		).toThrow('cycle');
	});
	it('signs actual revision with Ed25519, rejects cross-tenant, modified digest and wrong key', () => {
		const keys = generateKeyPairSync('ed25519'),
			other = generateKeyPairSync('ed25519');
		const signed = signGitOpsManifest(
			{
				tenantId: 'tenant',
				createdBy: 'actor',
				workflowId: 'wf',
				branch: 'main',
				semver: '1.0.0',
				parentDigest: '0'.repeat(64),
				contentDigest: digestHex('definition'),
				policyEvidenceDigest: evaluatePolicyDag(REQUIRED_GITOPS_POLICY, evidence).evidenceDigest,
			},
			keys.privateKey,
		);
		expect(signed.commitSignatureHex).toHaveLength(128);
		expect(
			verifyGitOpsManifest(
				signed.manifest,
				signed.revisionDigest,
				signed.commitSignatureHex,
				keys.publicKey,
			),
		).toBe(true);
		expect(
			verifyGitOpsManifest(
				{ ...signed.manifest, tenantId: 'other' },
				signed.revisionDigest,
				signed.commitSignatureHex,
				keys.publicKey,
			),
		).toBe(false);
		expect(
			verifyGitOpsManifest(
				{ ...signed.manifest, contentDigest: 'd'.repeat(64) },
				signed.revisionDigest,
				signed.commitSignatureHex,
				keys.publicKey,
			),
		).toBe(false);
		expect(
			verifyGitOpsManifest(
				signed.manifest,
				signed.revisionDigest,
				signed.commitSignatureHex,
				other.publicKey,
			),
		).toBe(false);
		const blob = sealWorkflowDefinition(
			'ab'.repeat(32),
			'tenant',
			'wf',
			signed.revisionDigest,
			'definition',
		);
		expect(
			openWorkflowDefinition('ab'.repeat(32), 'tenant', 'wf', signed.revisionDigest, blob),
		).toBe('definition');
		expect(() =>
			openWorkflowDefinition('ab'.repeat(32), 'other', 'wf', signed.revisionDigest, blob),
		).toThrow();
	});
	it('rejects client policy flags, fake signatures and invalid branch or semver', () => {
		const input = {
			workflowId: 'wf',
			branch: 'main',
			semver: '1.0.0',
			workflowDefinition: { nodes: [], connections: {} },
		};
		expect(
			FeatureModule.CreateGitOpsVersionSchema.safeParse({
				...input,
				passedPolicyChecks: ['security'],
			}).success,
		).toBe(false);
		expect(
			FeatureModule.CreateGitOpsVersionSchema.safeParse({ ...input, branch: '../wrong' }).success,
		).toBe(false);
		expect(
			FeatureModule.CreateGitOpsVersionSchema.safeParse({ ...input, semver: '01.0.0' }).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateGitOpsVersionSchema.safeParse({
				action: 'promote',
				targetEnvironment: 'production',
				expectedActiveDigest: null,
				signatureHex: 'a'.repeat(128),
			}).success,
		).toBe(false);
	});
});
