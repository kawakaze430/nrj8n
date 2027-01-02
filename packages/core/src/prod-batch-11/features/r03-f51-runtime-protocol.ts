import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';

export type HandoffSource = 'r38_open_jarvis' | 'r40_plane_agent';
export type HandoffPrincipal = { tenantId: string; actorId: string };
export type HandoffSuspendBody = {
	principal: HandoffPrincipal;
	sourceSystem: HandoffSource;
	agentSessionId: string;
	microVmId: string;
	checkpointRef: string;
	checkpointArtifactSha256: string;
	revision: string;
	suspendedAtMs: number;
	vmStoppedAtMs: number;
	vmStopped: true;
	keyId: string;
	expiresAtMs: number;
};
export type HandoffSuspendProof = { body: HandoffSuspendBody; signature: string };
export type HandoffPolicy = {
	callbackUrl: string;
	expectedWaitMinutes: number;
	multiStageApproval: boolean;
	requiredApprovals: number;
	approvalChannel: 'web' | 'slack' | 'email';
	approverIds: string[];
};
export type HandoffSuspendEvidence = {
	proof: HandoffSuspendProof;
	policy: HandoffPolicy;
	registeredAtMs: number;
};
export type HandoffRuntimeAction = 'resume' | 'cancel';
export type HandoffRuntimeScope = {
	tenantId: string;
	handoffId: string;
	sourceSystem: HandoffSource;
	agentSessionId: string;
	microVmId: string;
	checkpointRef: string;
	checkpointArtifactSha256: string;
	revision: string;
	checkpointDigestSha256: string;
	operationId: string;
	action: HandoffRuntimeAction;
	vmStoppedAtMs: number;
};
export type HandoffRuntimeReceipt = HandoffRuntimeScope & {
	outcome: 'resumed' | 'cancelled';
	completedAtMs: number;
	idleVmMinutesBurned: number;
	keyId: string;
};
const hex = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const timestamp = (v: unknown): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v > 0;
export const handoffRuntimeDigest = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
export const handoffRuntimeKeyId = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex');
export const handoffRuntimeBytes = (domain: string, body: unknown) =>
	Buffer.from(canonicalNrj8nJson([domain, body]), 'utf8');
export function signHandoffRuntimeProof(domain: string, body: unknown, key: KeyObject) {
	if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519')
		throw Error('Invalid Handoff signer.');
	return sign(null, handoffRuntimeBytes(domain, body), key).toString('hex');
}
export function verifyHandoffRuntimeProof(
	domain: string,
	body: unknown,
	signature: string,
	key: KeyObject,
) {
	return (
		key.type === 'public' &&
		key.asymmetricKeyType === 'ed25519' &&
		/^[a-f0-9]{128}$/.test(signature) &&
		verify(null, handoffRuntimeBytes(domain, body), key, Buffer.from(signature, 'hex'))
	);
}
export function validateSuspendProof(proof: HandoffSuspendProof, key: KeyObject, nowMs: number) {
	const b = proof.body;
	if (
		!b ||
		!b.principal ||
		!ref(b.principal.tenantId) ||
		!ref(b.principal.actorId) ||
		!['r38_open_jarvis', 'r40_plane_agent'].includes(b.sourceSystem) ||
		![b.agentSessionId, b.microVmId, b.checkpointRef].every(ref) ||
		!hex(b.checkpointArtifactSha256) ||
		!hex(b.revision) ||
		!timestamp(b.suspendedAtMs) ||
		!timestamp(b.vmStoppedAtMs) ||
		!timestamp(b.expiresAtMs) ||
		!timestamp(nowMs) ||
		!Object.is(b.vmStopped, true) ||
		b.vmStoppedAtMs < b.suspendedAtMs ||
		b.vmStoppedAtMs > nowMs + 5000 ||
		b.expiresAtMs <= nowMs ||
		b.expiresAtMs > nowMs + 300000 ||
		b.keyId !== handoffRuntimeKeyId(key) ||
		!verifyHandoffRuntimeProof('nrj8n-f51-suspend-v1', b, proof.signature, key)
	)
		throw Error('Signed stopped checkpoint evidence denied.');
	return b;
}
export function handoffRuntimeOperationId(
	tenantId: string,
	handoffId: string,
	checkpointDigestSha256: string,
	action: HandoffRuntimeAction,
) {
	return handoffRuntimeDigest([
		'f51-vm-operation-v1',
		tenantId,
		handoffId,
		checkpointDigestSha256,
		action,
	]);
}
export function validateHandoffRuntimeReceipt(
	receipt: HandoffRuntimeReceipt,
	expected: HandoffRuntimeScope,
	signature: string,
	key: KeyObject,
	nowMs: number,
) {
	if (
		!receipt ||
		!timestamp(nowMs) ||
		!timestamp(receipt.completedAtMs) ||
		Object.entries(expected).some(([k, v]) => receipt[k as keyof HandoffRuntimeScope] !== v) ||
		receipt.operationId !==
			handoffRuntimeOperationId(
				receipt.tenantId,
				receipt.handoffId,
				receipt.checkpointDigestSha256,
				receipt.action,
			) ||
		receipt.outcome !== (expected.action === 'resume' ? 'resumed' : 'cancelled') ||
		receipt.completedAtMs < expected.vmStoppedAtMs ||
		receipt.completedAtMs > nowMs + 5000 ||
		typeof receipt.idleVmMinutesBurned !== 'number' ||
		!Number.isFinite(receipt.idleVmMinutesBurned) ||
		receipt.idleVmMinutesBurned < 0 ||
		receipt.idleVmMinutesBurned > (receipt.completedAtMs - expected.vmStoppedAtMs) / 60000 + 1 ||
		receipt.keyId !== handoffRuntimeKeyId(key) ||
		!verifyHandoffRuntimeProof('nrj8n-f51-runtime-receipt-v1', receipt, signature, key)
	)
		throw Error('Signed VM runtime receipt invalid.');
	return receipt;
}
