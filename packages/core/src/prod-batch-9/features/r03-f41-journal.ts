import { createHash, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson, type Nrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export type DurableStep = {
	stepId: string;
	dependsOn: string[];
	kind: 'pure' | 'external' | 'approval';
	adapterRef: string;
};
export type DurablePlan = {
	tenantId: string;
	workflowId: string;
	executionId: string;
	revision: string;
	initialInputRef: string;
	initialInputDigest: string;
	steps: DurableStep[];
};
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const hex = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
export const journalHash = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
export const JOURNAL_GENESIS = '0'.repeat(64);
export function validateStepDagOrder(
	steps: ReadonlyArray<{ stepId: string; dependsOn: readonly string[] }>,
) {
	if (
		!steps.length ||
		steps.length > 500 ||
		new Set(steps.map((s) => s.stepId)).size !== steps.length
	)
		throw new TypeError('Invalid or duplicate step IDs.');
	const ids = new Set(steps.map((s) => s.stepId)),
		inDegree = new Map<string, number>(),
		adj = new Map<string, string[]>();
	for (const step of steps) {
		if (
			!ref(step.stepId) ||
			step.dependsOn.length > 64 ||
			new Set(step.dependsOn).size !== step.dependsOn.length
		)
			throw new TypeError('Invalid step dependencies.');
		inDegree.set(step.stepId, step.dependsOn.length);
		adj.set(step.stepId, []);
	}
	for (const step of steps)
		for (const dep of step.dependsOn) {
			if (!ids.has(dep) || dep === step.stepId)
				throw new TypeError('Unknown or self step dependency.');
			adj.get(dep)?.push(step.stepId);
		}
	const ready = [...inDegree.entries()]
			.filter(([, n]) => n === 0)
			.map(([id]) => id)
			.sort(),
		topologicalOrder: string[] = [];
	while (ready.length) {
		const id = ready.shift();
		if (id === undefined) break;
		topologicalOrder.push(id);
		for (const next of adj.get(id) ?? []) {
			const n = (inDegree.get(next) ?? 1) - 1;
			inDegree.set(next, n);
			if (n === 0) {
				ready.push(next);
				ready.sort();
			}
		}
	}
	return { topologicalOrder, isAcyclic: topologicalOrder.length === steps.length };
}
export function normalizeDurablePlan(plan: DurablePlan): DurablePlan {
	if (
		![plan.tenantId, plan.workflowId, plan.executionId, plan.revision, plan.initialInputRef].every(
			ref,
		) ||
		!hex(plan.initialInputDigest)
	)
		throw new TypeError('Invalid execution plan identity.');
	const steps = plan.steps
		.map((s) => ({
			stepId: s.stepId,
			dependsOn: [...s.dependsOn].sort(),
			kind: s.kind,
			adapterRef: s.adapterRef,
		}))
		.sort((a, b) => (a.stepId < b.stepId ? -1 : a.stepId > b.stepId ? 1 : 0));
	if (
		steps.some((s) => !['pure', 'external', 'approval'].includes(s.kind) || !ref(s.adapterRef)) ||
		!validateStepDagOrder(steps).isAcyclic
	)
		throw new TypeError('Invalid step plan or cyclic DAG.');
	return {
		tenantId: plan.tenantId,
		workflowId: plan.workflowId,
		executionId: plan.executionId,
		revision: plan.revision,
		initialInputRef: plan.initialInputRef,
		initialInputDigest: plan.initialInputDigest,
		steps,
	};
}
export type JournalKind =
	| 'execution_created'
	| 'step_reserved'
	| 'step_completed'
	| 'step_failed'
	| 'execution_completed';
export type JournalEvent = {
	tenantId: string;
	runId: string;
	sequence: number;
	prevHash: string;
	kind: JournalKind;
	stepId: string | null;
	data: Nrj8nJson;
	eventHash: string;
};
export function buildJournalEvent(input: Omit<JournalEvent, 'eventHash'>): JournalEvent {
	if (
		!ref(input.tenantId) ||
		!hex(input.runId) ||
		!hex(input.prevHash) ||
		!Number.isSafeInteger(input.sequence) ||
		input.sequence < 1 ||
		![
			'execution_created',
			'step_reserved',
			'step_completed',
			'step_failed',
			'execution_completed',
		].includes(input.kind) ||
		!(
			(input.kind.startsWith('step_') && ref(input.stepId)) ||
			(input.kind.startsWith('execution_') && input.stepId === null)
		)
	)
		throw new TypeError('Invalid journal event.');
	return {
		...input,
		eventHash: journalHash([
			'nrj8n-f41-event-v1',
			input.tenantId,
			input.runId,
			input.sequence,
			input.prevHash,
			input.kind,
			input.stepId,
			input.data,
		]),
	};
}
export function verifyDurableJournal(tenantId: string, runId: string, entries: JournalEvent[]) {
	let prev = JOURNAL_GENESIS,
		seq = 0;
	for (const entry of entries) {
		if (
			entry.tenantId !== tenantId ||
			entry.runId !== runId ||
			entry.sequence !== ++seq ||
			entry.prevHash !== prev ||
			buildJournalEvent(entry).eventHash !== entry.eventHash
		)
			throw new Error('Durable journal chain changed.');
		prev = entry.eventHash;
	}
	return { sequence: seq, tailHash: prev };
}
export type StepReceipt = {
	tenantId: string;
	workflowId: string;
	executionId: string;
	revision: string;
	runId: string;
	stepId: string;
	kind: DurableStep['kind'];
	operationId: string;
	inputDigest: string;
	outputDigest: string | null;
	outputRef: string | null;
	outcome: 'completed' | 'failed' | 'rejected';
	receiptId: string;
	keyId: string;
	signatureHex: string;
};
export function stepSigningBytes(r: Omit<StepReceipt, 'signatureHex'>) {
	return Buffer.from(
		JSON.stringify([
			'nrj8n-f41-step-v1',
			r.tenantId,
			r.workflowId,
			r.executionId,
			r.revision,
			r.runId,
			r.stepId,
			r.kind,
			r.operationId,
			r.inputDigest,
			r.outputDigest,
			r.outputRef,
			r.outcome,
			r.receiptId,
			r.keyId,
		]),
		'utf8',
	);
}
export function verifyStepReceipt(
	r: StepReceipt,
	expected: Pick<
		StepReceipt,
		| 'tenantId'
		| 'workflowId'
		| 'executionId'
		| 'revision'
		| 'runId'
		| 'stepId'
		| 'kind'
		| 'operationId'
		| 'inputDigest'
	>,
	key: KeyObject,
) {
	if (
		!r ||
		Object.keys(r).sort().join(',') !==
			[
				'tenantId',
				'workflowId',
				'executionId',
				'revision',
				'runId',
				'stepId',
				'kind',
				'operationId',
				'inputDigest',
				'outputDigest',
				'outputRef',
				'outcome',
				'receiptId',
				'keyId',
				'signatureHex',
			]
				.sort()
				.join(',') ||
		Object.entries(expected).some(([k, v]) => r[k as keyof typeof expected] !== v) ||
		!ref(r.receiptId) ||
		!ref(r.keyId) ||
		!['completed', 'failed', 'rejected'].includes(r.outcome) ||
		!/^([a-f0-9]{128})$/.test(r.signatureHex) ||
		key.asymmetricKeyType !== 'ed25519'
	)
		throw new TypeError('Step receipt scope mismatch.');
	if (
		r.outcome === 'completed'
			? !hex(r.outputDigest) || !ref(r.outputRef)
			: r.outputDigest !== null || r.outputRef !== null
	)
		throw new TypeError('Invalid step output checkpoint.');
	if (!verify(null, stepSigningBytes(r), key, Buffer.from(r.signatureHex, 'hex')))
		throw new TypeError('Step receipt signature invalid.');
	return r;
}
