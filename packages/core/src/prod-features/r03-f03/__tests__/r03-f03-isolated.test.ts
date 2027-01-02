import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-1/features/r03-f03-hitl-approvals';
import { sha256Canonical } from '../../../prod-batch-1/shared/resilience-and-crypto';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F03 (hitl-approvals) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000010300-CreateNrj8nR03F03Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_core_f03_state_f03');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-1/features/r03-f03-hitl-approvals.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F03 authorization and deterministic approval deltas', () => {
	const input = {
		version: 1,
		decision: 'approve' as const,
		lamportClock: 1,
	};
	const actor = { tenantId: 'tenant-a', actorId: 'reviewer-a' };
	const now = Date.parse('2027-01-01T10:00:00Z');
	const row = (): FeatureStateFixture => ({
		id: 'approval-id',
		tenantId: 'tenant-a',
		idempotencyKey: 'create-key',
		status: 'pending',
		version: 1,
		auditChecksum: 'a'.repeat(64),
		createdAt: '2027-01-01T09:00:00Z',
		updatedAt: '2027-01-01T09:00:00Z',
		payload: {
			workflowId: 'workflow',
			nodeId: 'node',
			title: 'Approval',
			createdBy: 'creator',
			requestDigest: 'b'.repeat(64),
			requiredQuorum: 2,
			approvers: ['reviewer-a', 'reviewer-b'],
			decisions: [],
			lamportClock: 0,
			quorumMet: false,
			rejected: false,
			expiresAt: '2027-01-01T11:00:00Z',
			degradedFallbackUsed: true,
			cloudEvent: {
				specversion: '1.0',
				id: 'event',
				source: '/f03',
				type: FeatureModule.HITL_APPROVAL_EVENT_TYPE,
				time: '2027-01-01T09:00:00Z',
				datacontenttype: 'application/json',
				subject: 'workflow:node',
				tenantid: 'tenant-a',
				data: {},
			},
		},
	});

	it('rejects actor overrides, unknown fields and unbounded clocks', () => {
		expect(
			FeatureModule.UpdateHitlApprovalSchema.safeParse({ ...input, actorId: 'reviewer-b' }).success,
		).toBe(false);
		expect(
			FeatureModule.UpdateHitlApprovalSchema.safeParse({ ...input, lamportClock: Infinity })
				.success,
		).toBe(false);
		expect(FeatureModule.UpdateHitlApprovalSchema.safeParse({ ...input, version: 0 }).success).toBe(
			false,
		);
	});

	it('rejects unassigned actors, cross-tenant requests, expired approvals and future versions', () => {
		for (const [principal, payload, time] of [
			[{ ...actor, actorId: 'stranger' }, input, now],
			[{ ...actor, tenantId: 'tenant-b' }, input, now],
			[actor, input, Date.parse('2027-01-01T11:00:00Z')],
			[actor, { ...input, version: 2 }, now],
		] as const) {
			expect(() => FeatureModule.applyHitlDecision(row(), principal, payload, time)).toThrow(
				FeatureModule.HitlApprovalError,
			);
		}
	});

	it('merges two distinct stale snapshot votes but rejects duplicates and terminal changes', () => {
		const first = FeatureModule.applyHitlDecision(row(), actor, input, now);
		expect(first.status).toBe('pending');
		const current = { ...row(), ...first, version: 2 };
		expect(() => FeatureModule.applyHitlDecision(current, actor, input, now)).toThrow(
			'Actor already voted',
		);
		const second = FeatureModule.applyHitlDecision(
			current,
			{ ...actor, actorId: 'reviewer-b' },
			input,
			now + 1,
		);
		expect(second.status).toBe('approved');
		expect(second.payload.decisions.map((vote) => vote.actorId)).toEqual([
			'reviewer-a',
			'reviewer-b',
		]);
		expect(second.payload.lamportClock).toBe(3);
		expect(() =>
			FeatureModule.applyHitlDecision(
				{ ...row(), ...second, version: 3 },
				actor,
				{ ...input, decision: 'reject' },
				now + 2,
			),
		).toThrow('already terminal');
	});

	it('checks canonical persisted checksums and rejects non-monotonic vote evidence', () => {
		const first = row();
		const valid = { ...first, auditChecksum: sha256Canonical({
			tenantId: first.tenantId, idempotencyKey: first.idempotencyKey,
			status: first.status, payload: first.payload,
		}) };
		expect(() => FeatureModule.assertHitlApprovalEvidence(valid)).not.toThrow();
		expect(() => FeatureModule.assertHitlApprovalEvidence(first)).toThrow('Canonical approval evidence invalid');
		const delta = FeatureModule.applyHitlDecision(valid, actor, input, now);
		const voted = { ...valid, ...delta, version: 2 };
		const signed = { ...voted, auditChecksum: sha256Canonical({
			tenantId: voted.tenantId, id: voted.id, version: voted.version, status: voted.status, payload: voted.payload,
		}) };
		expect(() => FeatureModule.assertHitlApprovalEvidence(signed)).not.toThrow();
		const corrupted = { ...signed.payload, lamportClock: 0 };
		expect(() => FeatureModule.assertHitlApprovalEvidence({
			...signed, payload: corrupted,
			auditChecksum: sha256Canonical({tenantId: signed.tenantId, id: signed.id, version: signed.version, status: signed.status, payload: corrupted}),
		})).toThrow('Canonical approval evidence invalid');
	});

	it('records a rejection without fabricating quorum', () => {
		const rejected = FeatureModule.applyHitlDecision(
			row(),
			actor,
			{ ...input, decision: 'reject' },
			now,
		);
		expect(rejected.status).toBe('rejected');
		expect(rejected.payload.quorumMet).toBe(false);
	});
});

type FeatureStateFixture = Parameters<typeof FeatureModule.applyHitlDecision>[0];
