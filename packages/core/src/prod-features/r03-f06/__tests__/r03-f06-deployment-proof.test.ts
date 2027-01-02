import {
	deploymentFence,
	deploymentPatch,
	deploymentReceipt,
	SCALE_MARKER,
	type DeploymentBinding,
	type DeploymentState,
	type DeploymentScaleRequest,
} from '../../../prod-batch-2/features/r03-f06-deployment-proof';
import { computeScaleDecision } from '../../../prod-batch-2/features/r03-f06-scaling-decision';

const binding: DeploymentBinding = {
	tenantId: 'project-1',
	queueName: 'jobs-dedicated',
	namespace: 'default',
	deployment: 'workers',
	deploymentUid: 'deployment-uid',
	maxWorkers: 10,
	allowScaleDown: true,
	minimumGraceSeconds: 300,
};
const state: DeploymentState = {
	uid: binding.deploymentUid,
	namespace: binding.namespace,
	name: binding.deployment,
	resourceVersion: '123',
	generation: 5,
	labels: { 'nrj8n.dev/tenant': binding.tenantId, 'nrj8n.dev/queue': binding.queueName },
	annotations: { unrelated: 'keep' },
	annotationsPresent: true,
	replicas: 4,
	observedGeneration: 5,
	readyReplicas: 4,
	availableReplicas: 4,
	updatedReplicas: 4,
	currentReplicas: 4,
	graceSeconds: 300,
};
const request: DeploymentScaleRequest = {
	operationId: 'a5c69b72-12de-4202-a78a-72389f330a53',
	tenantId: binding.tenantId,
	queueName: binding.queueName,
	expectedWorkers: 4,
	desiredWorkers: 6,
	providerFence: deploymentFence(binding, state),
};
describe('F06 actual deployment fence and receipt proof', () => {
	it('requires resourceVersion, UID, generation and expected replica count in CAS; preserves unrelated annotations', () => {
		const result = deploymentPatch(binding, state, request, { waiting: 20, active: 5 });
		expect(result.slice(0, 4)).toEqual([
			{ op: 'test', path: '/metadata/resourceVersion', value: '123' },
			{ op: 'test', path: '/metadata/uid', value: state.uid },
			{ op: 'test', path: '/metadata/generation', value: 5 },
			{ op: 'test', path: '/spec/replicas', value: 4 },
		]);
		expect(result[4].value).toMatchObject({ unrelated: 'keep' });
		const updated = {
			...state,
			generation: 6,
			replicas: 6,
			resourceVersion: '124',
			annotations: result[4].value as Record<string, string>,
		};
		expect(deploymentReceipt(binding, updated, request)).toMatchObject({
			applied: true,
			desiredWorkers: 6,
		});
		expect(updated.readyReplicas).toBe(4);
		expect(() => deploymentPatch(binding, updated, request, { waiting: 20, active: 5 })).toThrow();
		expect(() => deploymentReceipt(binding, { ...updated, replicas: 7 }, request)).toThrow();
		expect(() => deploymentReceipt(binding, { ...updated, generation: 7 }, request)).toThrow();
	});
	it.each([
		{ uid: 'wrong' },
		{ namespace: 'wrong' },
		{ generation: 6 },
		{ replicas: 5 },
		{ labels: { 'nrj8n.dev/tenant': 'other', 'nrj8n.dev/queue': binding.queueName } },
		{ annotations: { [SCALE_MARKER]: 'changed' } },
		{ readyReplicas: 3 },
	])('holds inconsistent deployment %o', (change) => {
		expect(() =>
			deploymentPatch(binding, { ...state, ...change }, request, { waiting: 20, active: 0 }),
		).toThrow();
	});
	it('rejects out-of-cap, unpinned or cross-scope operations and unsafe drain', () => {
		for (const update of [
			{ desiredWorkers: 11 },
			{ providerFence: undefined },
			{ tenantId: 'foreign' },
			{ queueName: 'jobs' },
		])
			expect(() =>
				deploymentPatch(binding, state, { ...request, ...update }, { waiting: 0, active: 0 }),
			).toThrow();
		const down = { ...request, desiredWorkers: 2 };
		expect(() => deploymentPatch(binding, state, down, { waiting: 0, active: 1 })).toThrow();
		expect(() => deploymentPatch(binding, state, down, { waiting: 1, active: 0 })).toThrow();
		expect(() =>
			deploymentPatch({ ...binding, allowScaleDown: false }, state, down, {
				waiting: 0,
				active: 0,
			}),
		).toThrow();
		expect(() =>
			deploymentPatch(binding, { ...state, graceSeconds: 299 }, down, { waiting: 0, active: 0 }),
		).toThrow();
		expect(deploymentPatch(binding, state, down, { waiting: 0, active: 0 })[5]).toEqual({
			op: 'replace',
			path: '/spec/replicas',
			value: 2,
		});
	});
	it('keeps a protected drain floor separate from measured busy workers and holds a capacity conflict', () => {
		const policy = {
			minWorkers: 1,
			maxWorkers: 10,
			targetJobsPerWorker: 2,
			scaleUpStep: 2,
			scaleDownStep: 2,
			cooldownMs: 0,
			telemetryMaxAgeMs: 1000,
			memoryCeilingMb: 512,
		};
		const sample = {
			observedAtMs: 1000,
			queueDepth: 0,
			inFlightJobs: 0,
			readyWorkers: 4,
			busyWorkers: 0,
			protectedWorkerFloor: 4,
			observedQueryMemoryMb: null,
		};
		expect(computeScaleDecision(policy, sample, 1000, null, 10)).toMatchObject({
			desiredWorkers: null,
			reason: 'steady',
			memoryPressure: null,
		});
		expect(computeScaleDecision(policy, sample, 1000, null, 3)).toMatchObject({
			desiredWorkers: null,
			reason: 'capacity_conflict',
		});
		expect(
			computeScaleDecision(policy, { ...sample, protectedWorkerFloor: 0 }, 1000, null, 10),
		).toMatchObject({ desiredWorkers: 2, reason: 'scale_down' });
	});
});
