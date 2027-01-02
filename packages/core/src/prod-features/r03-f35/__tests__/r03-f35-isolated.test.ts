import { generateKeyPairSync } from 'node:crypto';
import {
	agentDigest,
	validatePlanDagKahn,
	compileBoundedPlan,
	signAgentPlan,
	verifyAgentPlan,
	signAgentStep,
	verifyAgentStep,
	type AgentPlanReceipt,
	type AgentStepReceipt,
} from '../../../prod-batch-7/features/r03-f35-verified-plan';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as FeatureModule from '../../../prod-batch-7/features/r03-f35-autonomous-agent';

const repositoryRoot = resolve(__dirname, '../../../../../..');

describe('R03-F35 (autonomous-agent) isolated branch verification', () => {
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
			'packages/@n8n/db/src/migrations/postgres/177000013500-CreateNrj8nR03F35Table.sql',
		);
		const sql = readFileSync(migrationPath, 'utf8');
		expect(sql).toContain('CREATE TABLE IF NOT EXISTS nrj8n_autonomous_agent_runs_f35');
		expect(sql).toContain('tenant_id');
		expect(sql).toContain('version');
	});

	it('contains zero spoofable identity headers or toy hashes in feature module', () => {
		const featurePath = resolve(
			repositoryRoot,
			'packages/core/src/prod-batch-7/features/r03-f35-autonomous-agent.ts',
		);
		const source = readFileSync(featurePath, 'utf8');
		expect(source).not.toMatch(/x-tenant-id|x-actor-id|x-actor-roles|x-actor-permissions/i);
		expect(source).not.toMatch(/createHash\(['"]md5['"]\)|2166136261/);
	});
});

describe('F35 signed bounded plan and execution evidence', () => {
	it('rejects cycles, duplicate steps, missing deps, unknown tools and cap overflow', () => {
		expect(
			validatePlanDagKahn([
				{ id: 'b', dependsOn: ['a'] },
				{ id: 'a', dependsOn: [] },
			]),
		).toEqual({ topologicalOrder: ['a', 'b'], isAcyclic: true });
		expect(
			validatePlanDagKahn([
				{ id: 'a', dependsOn: ['b'] },
				{ id: 'b', dependsOn: ['a'] },
			]).isAcyclic,
		).toBe(false);
		expect(() =>
			validatePlanDagKahn([
				{ id: 'a', dependsOn: [] },
				{ id: 'a', dependsOn: [] },
			]),
		).toThrow();
		expect(() => validatePlanDagKahn([{ id: 'a', dependsOn: ['missing'] }])).toThrow();
		const plan: AgentPlanReceipt = {
			binding: agentDigest('p'),
			keyId: 'planner',
			plannerRef: 'r38',
			planningCostMicros: 5,
			steps: [
				{
					id: 'a',
					toolRef: 'read',
					dependsOn: [],
					inputRef: 'input',
					inputDigest: agentDigest('input'),
				},
			],
		};
		expect(
			compileBoundedPlan(plan, [{ toolRef: 'read', mode: 'read', maxCostMicros: 20 }], 5, 25)
				.maxReservedMicros,
		).toBe(25);
		expect(() =>
			compileBoundedPlan(plan, [{ toolRef: 'read', mode: 'read', maxCostMicros: 20 }], 5, 24),
		).toThrow();
		expect(() => compileBoundedPlan(plan, [], 5, 25)).toThrow();
	});
	it('rejects modified native plan and step receipts and over-reservation cost', () => {
		const keys = generateKeyPairSync('ed25519'),
			binding = agentDigest('binding'),
			plan: AgentPlanReceipt = {
				binding,
				keyId: 'planner',
				plannerRef: 'r38',
				planningCostMicros: 5,
				steps: [],
			};
		const signed = signAgentPlan(plan, keys.privateKey);
		expect(() => verifyAgentPlan(plan, binding, 10, signed, keys.publicKey)).not.toThrow();
		expect(() => verifyAgentPlan(plan, binding, 4, signed, keys.publicKey)).toThrow();
		expect(() =>
			verifyAgentPlan({ ...plan, planningCostMicros: 1 }, binding, 10, signed, keys.publicKey),
		).toThrow();
		const step: AgentStepReceipt = {
				binding,
				operationId: agentDigest('op'),
				keyId: 'executor',
				stepId: 'one',
				outcome: 'completed',
				costMicros: 4,
				outputRef: 'output',
				outputDigest: agentDigest('result'),
				spinUpMs: 20,
			},
			proof = signAgentStep(step, keys.privateKey);
		expect(() =>
			verifyAgentStep(step, binding, step.operationId, 'one', 4, proof, keys.publicKey),
		).not.toThrow();
		expect(() =>
			verifyAgentStep(step, binding, step.operationId, 'one', 3, proof, keys.publicKey),
		).toThrow();
		expect(() =>
			verifyAgentStep(
				{ ...step, outputRef: 'other' },
				binding,
				step.operationId,
				'one',
				10,
				proof,
				keys.publicKey,
			),
		).toThrow();
	});
});
