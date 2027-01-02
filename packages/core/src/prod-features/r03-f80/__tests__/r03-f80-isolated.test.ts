import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
	validateAutonomousPlan,
	derivePlanEffects,
	checkReservation,
	validateAutonomousApproval,
} from '../../../prod-batch-16/features/r03-f80-plan-gates';
import * as FeatureModule from '../../../prod-batch-16/features/r03-f80-autonomous-nl-execution';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F80 (autonomous-nl-execution) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000018000-CreateNrj8nR03F80Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_autonomous_nl_exec_f80');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-16/features/r03-f80-autonomous-nl-execution.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F80 strict plan, authoritative effects and approval gate', () => {
	const tools = ['synthesize_workflow_dag', 'trigger_durable_workflow'] as const;
	const nodes = [
		{ id: 'a', tool: 'synthesize_workflow_dag', dependsOn: [], inputRef: 'ref-a' },
		{ id: 'b', tool: 'trigger_durable_workflow', dependsOn: ['a'], inputRef: 'ref-b' },
	];
	it('rejects cycles, unknown capabilities, excess steps and false read-only classification', () => {
		const plan = validateAutonomousPlan(nodes, tools, 2);
		expect(plan.order).toEqual(['a', 'b']);
		expect(() => validateAutonomousPlan(nodes, tools, 1)).toThrow();
		expect(() =>
			validateAutonomousPlan([{ ...nodes[0], dependsOn: ['b'] }, nodes[1]], tools, 2),
		).toThrow();
		expect(() => validateAutonomousPlan(nodes, ['synthesize_workflow_dag'], 2)).toThrow();
		expect(
			derivePlanEffects(plan, [
				{ nodeId: 'a', effect: 'read' },
				{ nodeId: 'b', effect: 'read' },
			]).requiresApproval,
		).toBe(true);
		expect(
			derivePlanEffects(plan, [
				{ nodeId: 'a', effect: 'read' },
				{ nodeId: 'b', effect: 'payment' },
			]).hasPayment,
		).toBe(true);
	});
	it('requires independent tenant/plan-bound unexpired approval and hard reservation', () => {
		const proof = {
			approvalId: 'ap',
			tenantId: 'tenant',
			approverId: 'other',
			planDigest: 'a'.repeat(64),
			status: 'approved',
			expiresAt: '2027-01-02T00:00:00Z',
		};
		const now = Date.parse('2027-01-01T00:00:00Z');
		expect(
			validateAutonomousApproval(proof, 'tenant', 'owner', proof.planDigest, 'ap', now).approverId,
		).toBe('other');
		expect(() =>
			validateAutonomousApproval(
				{ ...proof, approverId: 'owner' },
				'tenant',
				'owner',
				proof.planDigest,
				'ap',
				now,
			),
		).toThrow();
		expect(() =>
			validateAutonomousApproval(
				{ ...proof, tenantId: 'other' },
				'tenant',
				'owner',
				proof.planDigest,
				'ap',
				now,
			),
		).toThrow();
		expect(() => checkReservation(10, 8, 0, 5, 3, 0, 3, 1)).toThrow();
		expect(() => checkReservation(10, 8, 0, 5, 3, 0, 2, 2)).not.toThrow();
		expect(
			FeatureModule.UpdateAutonomousNlExecSchema.safeParse({
				version: 1,
				action: 'promote',
				reserveBudgetCents: 1,
				reserveSteps: 1,
				hitlApprovedBy: 'forged',
			}).success,
		).toBe(false);
	});
});
