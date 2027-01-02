import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'node:crypto';

export const AUTONOMOUS_TOOLS = [
	'synthesize_workflow_dag',
	'validate_and_mock_run',
	'deploy_shadow_replay',
	'inspect_dlq_and_patch',
	'compile_llm_to_deterministic',
	'trigger_durable_workflow',
] as const;
export type AutonomousTool = (typeof AUTONOMOUS_TOOLS)[number];
export type ToolEffect = 'read' | 'external-write' | 'payment';
export interface PlanNode {
	id: string;
	tool: AutonomousTool;
	dependsOn: string[];
	inputRef: string;
}
export interface ValidatedPlan {
	nodes: PlanNode[];
	order: string[];
	planDigest: string;
}
const REF = /^[A-Za-z0-9_.:-]{1,128}$/;
const digest = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');

export function validateAutonomousPlan(
	raw: unknown,
	allowed: readonly AutonomousTool[],
	maxSteps: number,
): ValidatedPlan {
	if (
		!Number.isSafeInteger(maxSteps) ||
		maxSteps < 1 ||
		maxSteps > 50 ||
		!Array.isArray(raw) ||
		raw.length < 1 ||
		raw.length > maxSteps
	)
		throw new Error('Plan exceeds step limit.');
	const nodes: PlanNode[] = raw
		.map((value: unknown) => {
			if (!value || typeof value !== 'object' || Array.isArray(value))
				throw new Error('Invalid plan node.');
			const x = value as Record<string, unknown>;
			if (
				Object.keys(x).length !== 4 ||
				!['id', 'tool', 'dependsOn', 'inputRef'].every((k) => Object.hasOwn(x, k)) ||
				typeof x.id !== 'string' ||
				!REF.test(x.id) ||
				typeof x.tool !== 'string' ||
				!allowed.includes(x.tool as AutonomousTool) ||
				!Array.isArray(x.dependsOn) ||
				x.dependsOn.length > maxSteps ||
				x.dependsOn.some((d) => typeof d !== 'string' || !REF.test(d)) ||
				new Set(x.dependsOn).size !== x.dependsOn.length ||
				typeof x.inputRef !== 'string' ||
				!REF.test(x.inputRef)
			)
				throw new Error('Invalid or unauthorized plan node.');
			return {
				id: x.id,
				tool: x.tool as AutonomousTool,
				dependsOn: [...(x.dependsOn as string[])].sort(),
				inputRef: x.inputRef,
			};
		})
		.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
	const byId = new Map(nodes.map((node) => [node.id, node]));
	if (byId.size !== nodes.length) throw new Error('Duplicate plan node.');
	const visiting = new Set<string>(),
		done = new Set<string>(),
		order: string[] = [];
	function visit(id: string) {
		if (done.has(id)) return;
		if (visiting.has(id)) throw new Error('Plan dependency cycle.');
		const node = byId.get(id);
		if (!node) throw new Error('Unknown plan dependency.');
		visiting.add(id);
		for (const dependency of node.dependsOn) visit(dependency);
		visiting.delete(id);
		done.add(id);
		order.push(id);
	}
	for (const node of nodes) visit(node.id);
	return { nodes, order, planDigest: digest({ nodes, order }) };
}

export interface ToolClassification {
	nodeId: string;
	effect: ToolEffect;
}
export function derivePlanEffects(plan: ValidatedPlan, evidence: readonly ToolClassification[]) {
	if (
		evidence.length !== plan.nodes.length ||
		new Set(evidence.map((x) => x.nodeId)).size !== evidence.length
	)
		throw new Error('Missing authoritative tool classification.');
	const byId = new Map(evidence.map((x) => [x.nodeId, x.effect]));
	let requiresApproval = false,
		hasPayment = false;
	for (const node of plan.nodes) {
		const effect = byId.get(node.id);
		if (effect !== 'read' && effect !== 'external-write' && effect !== 'payment')
			throw new Error('Invalid tool capability classification.');
		// These operations can write production state; registry cannot downgrade.
		if (
			['trigger_durable_workflow', 'inspect_dlq_and_patch', 'deploy_shadow_replay'].includes(
				node.tool,
			) ||
			effect !== 'read'
		)
			requiresApproval = true;
		if (effect === 'payment') hasPayment = true;
	}
	return { requiresApproval, hasPayment };
}
export function checkReservation(
	maxBudget: number,
	spent: number,
	reserved: number,
	maxSteps: number,
	used: number,
	reservedSteps: number,
	nextBudget: number,
	nextSteps: number,
) {
	if (
		[maxBudget, spent, reserved, maxSteps, used, reservedSteps, nextBudget, nextSteps].some(
			(n) => !Number.isSafeInteger(n) || n < 0,
		) ||
		nextBudget < 1 ||
		nextSteps < 1 ||
		reserved !== 0 ||
		reservedSteps !== 0 ||
		spent + nextBudget > maxBudget ||
		used + nextSteps > maxSteps
	)
		throw new Error('Budget or step reservation exceeded.');
}
export interface AutonomousApproval {
	approvalId: string;
	tenantId: string;
	approverId: string;
	planDigest: string;
	status: 'approved';
	expiresAt: string;
}
export function validateAutonomousApproval(
	raw: unknown,
	tenantId: string,
	creatorId: string,
	planDigest: string,
	approvalId: string,
	nowMs = Date.now(),
): AutonomousApproval {
	if (!raw || typeof raw !== 'object' || Array.isArray(raw))
		throw new Error('Approval not available.');
	const x = raw as Record<string, unknown>;
	if (
		x.approvalId !== approvalId ||
		x.tenantId !== tenantId ||
		x.planDigest !== planDigest ||
		x.status !== 'approved' ||
		typeof x.approverId !== 'string' ||
		!REF.test(x.approverId) ||
		x.approverId === creatorId ||
		typeof x.expiresAt !== 'string' ||
		!Number.isFinite(Date.parse(x.expiresAt)) ||
		Date.parse(x.expiresAt) <= nowMs
	)
		throw new Error('Approval does not bind an independent actor, current plan and tenant.');
	return {
		approvalId,
		tenantId,
		approverId: x.approverId,
		planDigest,
		status: 'approved',
		expiresAt: x.expiresAt,
	};
}
export interface AutonomousSealedData {
	alg: 'AES-256-GCM';
	iv: string;
	tag: string;
	ciphertext: string;
}
function domainKey(secret: string) {
	if (!/^[a-f0-9]{64}$/i.test(secret)) throw new Error('Invalid autonomous vault key.');
	return createHmac('sha256', Buffer.from(secret, 'hex')).update('nrj8n-f80-sealed-v1').digest();
}
function aad(tenant: string, actor: string, key: string, purpose: 'brief' | 'plan') {
	return Buffer.from(JSON.stringify([tenant, actor, key, purpose]));
}
export function sealAutonomousData(
	secret: string,
	tenant: string,
	actor: string,
	key: string,
	purpose: 'brief' | 'plan',
	text: string,
): AutonomousSealedData {
	if (Buffer.byteLength(text, 'utf8') > 64 * 1024) throw new Error('Autonomous data limit.');
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', domainKey(secret), iv);
	cipher.setAAD(aad(tenant, actor, key, purpose));
	const ciphertext = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
	return {
		alg: 'AES-256-GCM',
		iv: iv.toString('base64'),
		tag: cipher.getAuthTag().toString('base64'),
		ciphertext: ciphertext.toString('base64'),
	};
}
export function openAutonomousData(
	secret: string,
	tenant: string,
	actor: string,
	key: string,
	purpose: 'brief' | 'plan',
	data: AutonomousSealedData,
) {
	if (data.alg !== 'AES-256-GCM' || data.ciphertext.length > 88_000)
		throw new Error('Invalid sealed autonomous data.');
	const iv = Buffer.from(data.iv, 'base64'),
		tag = Buffer.from(data.tag, 'base64');
	if (iv.length !== 12 || tag.length !== 16) throw new Error('Invalid sealed autonomous data.');
	const decipher = createDecipheriv('aes-256-gcm', domainKey(secret), iv);
	decipher.setAAD(aad(tenant, actor, key, purpose));
	decipher.setAuthTag(tag);
	return Buffer.concat([
		decipher.update(Buffer.from(data.ciphertext, 'base64')),
		decipher.final(),
	]).toString('utf8');
}
