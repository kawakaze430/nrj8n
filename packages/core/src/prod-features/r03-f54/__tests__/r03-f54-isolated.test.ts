import { randomBytes, randomUUID } from 'node:crypto';
import {
	previewDigest,
	signApprovalCard,
	verifyApprovalCard,
	renderApprovalCard,
	type CardBinding,
} from '../../../prod-batch-11/features/r03-f54-card-protocol';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-11/features/r03-f54-hitl-approval-cards';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F54 (hitl-approval-cards) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000015400-CreateNrj8nR03F54Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_hitl_approval_cards_f54');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-11/features/r03-f54-hitl-approval-cards.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F54 channel card binding', () => {
	it('rejects changed recipient, channel, preview, approval revision, expiry and token signature', () => {
		const now = Date.now(),
			preview = '- old value\n+ new value',
			key = randomBytes(32),
			actor = { tenantId: 'tenant', actorId: 'approver' };
		const b: CardBinding = {
			id: randomUUID(),
			tenantId: actor.tenantId,
			recipientActorId: actor.actorId,
			approvalId: 'approval',
			approvalVersion: 1,
			channel: 'slack',
			previewKind: 'pr_diff',
			previewDigest: previewDigest(preview),
			destinationRef: 'channel-recipient',
			notBeforeMs: now - 1,
			expiresAtMs: now + 1000,
			keyId: 'key-v1',
		};
		const token = signApprovalCard(b, key);
		expect(() => verifyApprovalCard(token, b, key, actor, 'slack', now)).not.toThrow();
		for (const changed of [
			{ ...b, approvalVersion: 2 },
			{ ...b, previewDigest: 'a'.repeat(64) },
			{ ...b, destinationRef: 'wrong' },
			{ ...b, keyId: 'key-v2' },
		]) {
			expect(() => verifyApprovalCard(token, changed, key, actor, 'slack', now)).toThrow();
		}
		expect(() =>
			verifyApprovalCard(token, b, key, { ...actor, actorId: 'other' }, 'slack', now),
		).toThrow();
		expect(() => verifyApprovalCard(token, b, key, actor, 'teams', now)).toThrow();
		expect(() => verifyApprovalCard(token, b, key, actor, 'slack', now + 1000)).toThrow();
		expect(() => renderApprovalCard(b, preview + 'changed', token)).toThrow();
		expect(JSON.stringify(renderApprovalCard(b, preview, token))).toContain('plain_text');
		expect(
			JSON.stringify(renderApprovalCard({ ...b, channel: 'teams' }, preview, token)),
		).toContain('AdaptiveCard');
	});
});
