import { createHash } from 'node:crypto';

export type DeploymentFence = {
	deploymentUid: string;
	generation: number;
	priorOperation: string | null;
};
export type DeploymentBinding = {
	tenantId: string;
	queueName: string;
	namespace: string;
	deployment: string;
	deploymentUid: string;
	maxWorkers: number;
	allowScaleDown: boolean;
	minimumGraceSeconds: number;
};
export type DeploymentState = {
	uid: string;
	namespace: string;
	name: string;
	resourceVersion: string;
	generation: number;
	labels: Record<string, string>;
	annotations: Record<string, string>;
	annotationsPresent: boolean;
	replicas: number;
	observedGeneration: number;
	readyReplicas: number;
	availableReplicas: number;
	updatedReplicas: number;
	currentReplicas: number;
	graceSeconds: number;
};
export type DeploymentScaleRequest = {
	operationId: string;
	tenantId: string;
	queueName: string;
	expectedWorkers: number;
	desiredWorkers: number;
	providerFence?: DeploymentFence;
};
export const SCALE_MARKER = 'nrj8n.dev/last-scale-operation';
const fail = () => new Error('Deployment scope, generation or receipt proof changed.');
const integer = (v: number, min: number, max: number) =>
	Number.isSafeInteger(v) && v >= min && v <= max;
const digest = (v: string) => createHash('sha256').update(v).digest('hex');
const fenceKey = (f: DeploymentFence) =>
	JSON.stringify([f.deploymentUid, f.generation, f.priorOperation]);
export function validateDeploymentBinding(b: DeploymentBinding, d: DeploymentState) {
	if (
		d.uid !== b.deploymentUid ||
		d.namespace !== b.namespace ||
		d.name !== b.deployment ||
		d.labels['nrj8n.dev/tenant'] !== b.tenantId ||
		d.labels['nrj8n.dev/queue'] !== b.queueName ||
		!d.resourceVersion ||
		!integer(d.generation, 1, Number.MAX_SAFE_INTEGER) ||
		!integer(d.replicas, 0, 1000)
	)
		throw fail();
}
export function stableDeployment(d: DeploymentState) {
	return (
		d.observedGeneration === d.generation &&
		[d.readyReplicas, d.availableReplicas, d.updatedReplicas, d.currentReplicas].every(
			(value) => value === d.replicas,
		)
	);
}
export function deploymentFence(b: DeploymentBinding, d: DeploymentState): DeploymentFence {
	validateDeploymentBinding(b, d);
	const prior = d.annotations[SCALE_MARKER] ?? null;
	if (prior !== null && (typeof prior !== 'string' || prior.length > 1024)) throw fail();
	return { deploymentUid: d.uid, generation: d.generation, priorOperation: prior };
}
function assertRequest(b: DeploymentBinding, r: DeploymentScaleRequest) {
	if (
		r.tenantId !== b.tenantId ||
		r.queueName !== b.queueName ||
		!/^[a-f0-9-]{36}$/i.test(r.operationId) ||
		!r.providerFence ||
		r.providerFence.deploymentUid !== b.deploymentUid ||
		!integer(r.expectedWorkers, 0, 1000) ||
		!integer(r.desiredWorkers, 1, b.maxWorkers) ||
		r.desiredWorkers === r.expectedWorkers
	)
		throw fail();
	return r.providerFence;
}
function marker(b: DeploymentBinding, r: DeploymentScaleRequest) {
	const f = assertRequest(b, r);
	return JSON.stringify({
		v: 1,
		operationId: r.operationId,
		tenant: r.tenantId,
		queue: r.queueName,
		expected: r.expectedWorkers,
		desired: r.desiredWorkers,
		fence: digest(fenceKey(f)),
	});
}
/** A persisted Kubernetes annotation and scale in the same CAS mutation prove
 * that operation's desired replicas were accepted, not that pods are ready. */
export function deploymentReceipt(
	b: DeploymentBinding,
	d: DeploymentState,
	r: DeploymentScaleRequest,
) {
	validateDeploymentBinding(b, d);
	const expected = marker(b, r),
		actual = d.annotations[SCALE_MARKER];
	if (actual === expected) {
		if (d.replicas !== r.desiredWorkers || d.generation !== assertRequest(b, r).generation + 1)
			throw fail();
		return {
			operationId: r.operationId,
			tenantId: r.tenantId,
			queueName: r.queueName,
			desiredWorkers: r.desiredWorkers,
			receiptId: 'k8s:' + digest(expected),
			applied: true as const,
			providerEvidence: {
				deploymentUid: d.uid,
				generation: d.generation,
				resourceVersion: d.resourceVersion,
				markerDigest: digest(expected),
			},
		};
	}
	if (fenceKey(deploymentFence(b, d)) !== fenceKey(assertRequest(b, r))) throw fail();
	return null;
}
export function deploymentPatch(
	b: DeploymentBinding,
	d: DeploymentState,
	r: DeploymentScaleRequest,
	counts: { waiting: number; active: number },
) {
	validateDeploymentBinding(b, d);
	if (deploymentReceipt(b, d, r)) throw fail();
	if (
		!stableDeployment(d) ||
		d.replicas !== r.expectedWorkers ||
		!integer(counts.waiting, 0, 10000000) ||
		!integer(counts.active, 0, 10000000)
	)
		throw fail();
	if (
		r.desiredWorkers < r.expectedWorkers &&
		(!b.allowScaleDown ||
			counts.active !== 0 ||
			counts.waiting !== 0 ||
			d.graceSeconds < b.minimumGraceSeconds)
	)
		throw fail();
	return [
		{ op: 'test', path: '/metadata/resourceVersion', value: d.resourceVersion },
		{ op: 'test', path: '/metadata/uid', value: d.uid },
		{ op: 'test', path: '/metadata/generation', value: d.generation },
		{ op: 'test', path: '/spec/replicas', value: r.expectedWorkers },
		{
			op: d.annotationsPresent ? 'replace' : 'add',
			path: '/metadata/annotations',
			value: { ...d.annotations, [SCALE_MARKER]: marker(b, r) },
		},
		{ op: 'replace', path: '/spec/replicas', value: r.desiredWorkers },
	];
}
