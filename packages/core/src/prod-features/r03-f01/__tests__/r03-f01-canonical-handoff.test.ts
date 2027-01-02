import { describe, it, expect } from 'vitest';
import {
	canonicalDagDefinitionDigest,
	canonicalDagDigest,
	canonicalDagRunId,
	canonicalDagRegistration,
	validateCanonicalDagReceipt,
	type CanonicalDagPlan,
} from '../../../prod-batch-1/features/r03-f01-canonical-handoff';
describe('F01 canonical handoff contract', () => {
	const plan: CanonicalDagPlan = {
		tenantId: 'tenant',
		workflowId: 'workflow',
		executionId: 'execution',
		revision: 'a'.repeat(64),
		initialInputRef: 'f01:execution:initial',
		initialInputDigest: 'b'.repeat(64),
		steps: [
			{ stepId: 'a', dependsOn: [], kind: 'pure', adapterRef: 'pure/a' },
			{ stepId: 'b', dependsOn: ['a'], kind: 'external', adapterRef: 'external/b' },
		],
	};
	const receipt = {
		runId: canonicalDagRunId(plan),
		planDigest: canonicalDagDigest(plan),
		revision: plan.revision,
		sequence: 6,
		tailHash: 'c'.repeat(64),
		status: 'completed' as const,
		completedStepIds: ['a', 'b'],
	};
	it('pins the exact plan and reusable registration operation', () => {
		expect(canonicalDagRegistration(plan).operationId).toBe(
			canonicalDagRegistration({ ...plan }).operationId,
		);
		expect(canonicalDagRegistration({ ...plan, executionId: 'another' }).operationId).not.toBe(
			canonicalDagRegistration(plan).operationId,
		);
		expect(validateCanonicalDagReceipt(plan, receipt)).toEqual(receipt);
		expect(() =>
			validateCanonicalDagReceipt(plan, { ...receipt, planDigest: '1'.repeat(64) }),
		).toThrow();
		expect(() =>
			validateCanonicalDagReceipt(plan, { ...receipt, completedStepIds: ['b', 'a'] }),
		).toThrow();
		expect(() =>
			validateCanonicalDagReceipt(plan, { ...receipt, completedStepIds: ['a'] }),
		).toThrow();
		expect(() =>
			validateCanonicalDagReceipt(plan, { ...receipt, completedStepIds: ['a', 'a'] }),
		).toThrow();
	});
	it('derives immutable normalized definition identity including node config', () => {
		const nodes = [
			{ id: 'b', dependsOn: ['a'], type: 'task', config: { value: 2 } },
			{ id: 'a', dependsOn: [], type: 'task', config: { value: 1 } },
		];
		expect(canonicalDagDefinitionDigest(nodes)).toBe(
			canonicalDagDefinitionDigest([...nodes].reverse()),
		);
		expect(canonicalDagDefinitionDigest(nodes)).not.toBe(
			canonicalDagDefinitionDigest([{ ...nodes[0], config: { value: 3 } }, nodes[1]]),
		);
	});
});
