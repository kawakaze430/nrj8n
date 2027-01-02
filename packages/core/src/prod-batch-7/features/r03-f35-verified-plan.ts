import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
const Ref = /^[A-Za-z0-9_.:/-]{1,160}$/,
	Hex = /^[a-f0-9]{64}$/;
export const agentDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
export interface AgentPlanStep {
	id: string;
	toolRef: string;
	dependsOn: string[];
	inputRef: string;
	inputDigest: string;
}
export interface AgentToolPolicy {
	toolRef: string;
	mode: 'read' | 'draft' | 'approval-required';
	maxCostMicros: number;
}
export interface AgentPlanReceipt {
	binding: string;
	keyId: string;
	plannerRef: string;
	planningCostMicros: number;
	steps: AgentPlanStep[];
}
export interface AgentStepReceipt {
	binding: string;
	operationId: string;
	keyId: string;
	stepId: string;
	outcome: 'completed' | 'failed';
	costMicros: number;
	outputRef: string;
	outputDigest: string;
	spinUpMs: number;
}
function exact(v: unknown, k: string) {
	return !!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === k;
}
function money(v: unknown) {
	return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= 50000000;
}
export function validatePlanDagKahn(
	steps: ReadonlyArray<{ id: string; dependsOn: readonly string[] }>,
) {
	if (!Array.isArray(steps) || steps.length < 1 || steps.length > 25)
		throw Error('Bounded plan step count invalid.');
	const ids = new Set<string>(),
		degree = new Map<string, number>(),
		adj = new Map<string, string[]>();
	for (const s of steps) {
		if (
			!s ||
			typeof s.id !== 'string' ||
			!Ref.test(s.id) ||
			ids.has(s.id) ||
			!Array.isArray(s.dependsOn) ||
			s.dependsOn.length > 20 ||
			new Set(s.dependsOn).size !== s.dependsOn.length
		)
			throw Error('Duplicate or invalid plan step.');
		ids.add(s.id);
		degree.set(s.id, 0);
		adj.set(s.id, []);
	}
	for (const s of steps)
		for (const dep of s.dependsOn) {
			if (!ids.has(dep) || dep === s.id) throw Error('Unknown or self dependency.');
			adj.get(dep)?.push(s.id);
			degree.set(s.id, (degree.get(s.id) ?? 0) + 1);
		}
	const ready = [...ids].filter((id) => degree.get(id) === 0).sort(),
		order: string[] = [];
	while (ready.length) {
		const id = ready.shift()!;
		order.push(id);
		for (const child of adj.get(id) ?? []) {
			const n = (degree.get(child) ?? 0) - 1;
			degree.set(child, n);
			if (n === 0) {
				ready.push(child);
				ready.sort();
			}
		}
	}
	return { topologicalOrder: order, isAcyclic: order.length === steps.length };
}
function planBytes(p: AgentPlanReceipt) {
	if (
		!exact(p, 'binding,keyId,plannerRef,planningCostMicros,steps') ||
		!Hex.test(p.binding) ||
		!Ref.test(p.keyId) ||
		!Ref.test(p.plannerRef) ||
		!money(p.planningCostMicros) ||
		!Array.isArray(p.steps) ||
		p.steps.length > 25
	)
		throw Error('Plan receipt schema invalid.');
	for (const s of p.steps)
		if (
			!exact(s, 'dependsOn,id,inputDigest,inputRef,toolRef') ||
			!Ref.test(s.id) ||
			!Ref.test(s.inputRef) ||
			!Hex.test(s.inputDigest) ||
			!Ref.test(s.toolRef) ||
			!Array.isArray(s.dependsOn) ||
			s.dependsOn.length > 20 ||
			s.dependsOn.some((d) => !Ref.test(d))
		)
			throw Error('Plan step schema invalid.');
	return Buffer.from(canonicalNrj8nJson(['f35-plan-v1', p]));
}
function stepBytes(s: AgentStepReceipt) {
	if (
		!exact(
			s,
			'binding,costMicros,keyId,operationId,outcome,outputDigest,outputRef,spinUpMs,stepId',
		) ||
		!Hex.test(s.binding) ||
		!Hex.test(s.operationId) ||
		!Ref.test(s.keyId) ||
		!Ref.test(s.stepId) ||
		!['completed', 'failed'].includes(s.outcome) ||
		!money(s.costMicros) ||
		!Ref.test(s.outputRef) ||
		!Hex.test(s.outputDigest) ||
		!Number.isFinite(s.spinUpMs) ||
		s.spinUpMs < 0 ||
		s.spinUpMs > 600000
	)
		throw Error('Step receipt schema invalid.');
	return Buffer.from(canonicalNrj8nJson(['f35-step-v1', s]));
}
function signature(data: Buffer, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid provider signing key.');
	return sign(null, data, key).toString('hex');
}
function verifySigned(data: Buffer, proof: string, key: KeyObject) {
	if (
		key.type !== 'public' ||
		key.asymmetricKeyType !== 'ed25519' ||
		!/^[a-f0-9]{128}$/.test(proof) ||
		!verify(null, data, key, Buffer.from(proof, 'hex'))
	)
		throw Error('Provider receipt signature invalid.');
}
export const signAgentPlan = (p: AgentPlanReceipt, key: KeyObject) => signature(planBytes(p), key);
export const signAgentStep = (p: AgentStepReceipt, key: KeyObject) => signature(stepBytes(p), key);
export function verifyAgentPlan(
	p: AgentPlanReceipt,
	binding: string,
	cap: number,
	proof: string,
	key: KeyObject,
) {
	if (p.binding !== binding || p.planningCostMicros > cap)
		throw Error('Plan receipt scope or budget mismatch.');
	verifySigned(planBytes(p), proof, key);
}
export function verifyAgentStep(
	s: AgentStepReceipt,
	binding: string,
	operationId: string,
	stepId: string,
	cap: number,
	proof: string,
	key: KeyObject,
) {
	if (
		s.binding !== binding ||
		s.operationId !== operationId ||
		s.stepId !== stepId ||
		s.costMicros > cap
	)
		throw Error('Step receipt scope or budget mismatch.');
	verifySigned(stepBytes(s), proof, key);
}
export function compileBoundedPlan(
	plan: AgentPlanReceipt,
	tools: readonly AgentToolPolicy[],
	maxSteps: number,
	maxBudget: number,
) {
	if (
		!money(maxBudget) ||
		!Number.isSafeInteger(maxSteps) ||
		maxSteps < 1 ||
		maxSteps > 25 ||
		plan.steps.length > maxSteps
	)
		throw Error('Plan exceeds run limits.');
	const sorted = validatePlanDagKahn(plan.steps);
	if (!sorted.isAcyclic) throw Error('Cyclic agent plan.');
	const allowed = new Map(tools.map((t) => [t.toolRef, t]));
	let reserved = plan.planningCostMicros;
	const steps = sorted.topologicalOrder.map((id, index) => {
		const step = plan.steps.find((s) => s.id === id)!,
			tool = allowed.get(step.toolRef);
		if (
			!tool ||
			!money(tool.maxCostMicros) ||
			!['read', 'draft', 'approval-required'].includes(tool.mode)
		)
			throw Error('Plan tool not explicitly approved.');
		reserved += tool.maxCostMicros;
		if (reserved > maxBudget) throw Error('Plan cost caps exceed hard budget.');
		return { ...step, order: index, mode: tool.mode, capMicros: tool.maxCostMicros };
	});
	return { steps, maxReservedMicros: reserved };
}
export function formatAgentSseFrame(
	event: 'planned' | 'step' | 'done' | 'halted',
	data: Record<string, unknown>,
) {
	if (!['planned', 'step', 'done', 'halted'].includes(event))
		throw Error('Invalid autonomous event.');
	const json = canonicalNrj8nJson(data);
	if (Buffer.byteLength(json) > 65536) throw Error('Agent event exceeds bound.');
	return 'event: ' + event + '\ndata: ' + json + '\n\n';
}
