import {
	createHash,
	createPrivateKey,
	createPublicKey,
	sign,
	verify,
	timingSafeEqual,
	type KeyObject,
} from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../db/nrj8n-mutation';
import type { FeatureStateRow } from '../db/postgres-repository';
import { sha256Canonical } from '../shared/resilience-and-crypto';
import {
	HitlApprovalError,
	type HitlApprovalPayload,
	type CreateHitlApprovalInput,
} from './r03-f03-hitl-approvals';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/);
const Sig = z.string().regex(/^[a-f0-9]{128}$/);
const Principal = z.object({ tenantId: Ref, actorId: Ref }).strict();
export const HitlRuntimeStepSchema = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		executionId: Ref,
		revision: Digest,
		runId: Digest,
		stepId: Ref,
		kind: z.literal('approval'),
		operationId: Digest,
		inputDigest: Digest,
		inputRef: Ref,
		adapterRef: Ref,
	})
	.strict();
export const HitlRuntimeEnvelopeSchema = z
	.object({ principal: Principal, workflowId: Ref, request: HitlRuntimeStepSchema })
	.strict();
export const HITL_RUNTIME_KEY_PREFIX = 'f03-f41:';
export const HITL_RUNTIME_METADATA = 'nrj8nF41Binding';
const Policy = z
	.object({
		nodeId: Ref,
		title: z.string().trim().min(1).max(512),
		approvers: z.array(Ref).min(1).max(100),
		requiredQuorum: z.number().int().min(1).max(20),
		expiresInSeconds: z.number().int().min(60).max(2592000),
	})
	.strict();
const Pin = z.object({ keyId: Digest, pem: z.string().max(512) }).strict();
const Config = z
	.object({
		projectionPrivateKeyEnv: Env,
		receiptPrivateKeyEnv: Env,
		historicalBindingKeys: z.array(Pin).max(20).default([]),
		bindings: z
			.array(
				z
					.object({
						principal: Principal,
						request: HitlRuntimeStepSchema,
						policy: Policy,
						tokenEnv: Env,
					})
					.strict(),
			)
			.min(1)
			.max(1000),
	})
	.strict();
const Proof = z
	.object({
		body: z
			.object({
				principal: Principal,
				request: HitlRuntimeStepSchema,
				policy: Policy,
				keyId: Digest,
			})
			.strict(),
		signature: Sig,
	})
	.strict();
type Person = z.infer<typeof Principal>;
export type HitlRuntimeStep = z.infer<typeof HitlRuntimeStepSchema>;
type Binding = z.infer<typeof Config>['bindings'][number];
type ApprovalRow = FeatureStateRow<HitlApprovalPayload>;
type Purpose = 'step/idempotency' | 'step/lookup' | 'step/execute' | 'step/output';
const denied = () =>
	new HitlApprovalError(
		'HITL_RUNTIME_DENIED',
		'Exact authorized approval runtime scope denied.',
		403,
	);
const invalid = () =>
	new HitlApprovalError(
		'HITL_RUNTIME_EVIDENCE_INVALID',
		'Immutable approval evidence invalid.',
		409,
	);
const unavailable = () =>
	new HitlApprovalError('HITL_RUNTIME_UNAVAILABLE', 'Canonical approval runtime unavailable.', 503);
const hash = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
const secretHash = (value: string) => createHash('sha256').update(value, 'utf8').digest();
const keyId = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex');
const sorted = (a: readonly string[]) => [...new Set(a)].sort();
export const hitlRuntimeIdempotencyKey = (r: HitlRuntimeStep) =>
	HITL_RUNTIME_KEY_PREFIX + r.operationId;
function exactRun(p: Person, r: HitlRuntimeStep) {
	return (
		p.tenantId === r.tenantId &&
		r.runId === hash(['f41-run', p.tenantId, r.workflowId, r.executionId]) &&
		r.operationId === hash(['f41-step', r.runId, r.stepId])
	);
}
function readPrivate(pem: string | undefined) {
	if (!pem) throw unavailable();
	const privateKey = createPrivateKey(pem),
		publicKey = createPublicKey(privateKey);
	if (privateKey.asymmetricKeyType !== 'ed25519') throw unavailable();
	return { privateKey, publicKey, keyId: keyId(publicKey) };
}
function deriveStatus(p: HitlApprovalPayload) {
	const rejects = p.decisions.some((v) => v.decision === 'reject'),
		quorum =
			!rejects && p.decisions.filter((v) => v.decision === 'approve').length >= p.requiredQuorum;
	return {
		status: rejects
			? 'rejected'
			: quorum
				? 'approved'
				: p.decisions.some((v) => v.decision === 'escalate')
					? 'escalated'
					: 'pending',
		quorum,
		rejects,
	};
}
/** A configured F41 worker may register a durable decision gate, but cannot
 * vote, set status, supply approvers, change the bound input or forge a receipt. */
export class ConfiguredHitlRuntimeAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly projection: ReturnType<typeof readPrivate>;
	private readonly receipt: ReturnType<typeof readPrivate>;
	private readonly bindingKeys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 2 * 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		this.projection = readPrivate(secret(this.config.projectionPrivateKeyEnv));
		this.receipt = readPrivate(secret(this.config.receiptPrivateKeyEnv));
		if (this.projection.keyId === this.receipt.keyId) throw unavailable();
		this.bindingKeys.set(this.projection.keyId, this.projection.publicKey);
		for (const pin of this.config.historicalBindingKeys) {
			if (
				this.bindingKeys.has(pin.keyId) ||
				pin.keyId === this.receipt.keyId ||
				!pin.pem.startsWith('-----BEGIN PUBLIC KEY-----')
			)
				throw unavailable();
			const k = createPublicKey(pin.pem);
			if (k.asymmetricKeyType !== 'ed25519' || keyId(k) !== pin.keyId) throw unavailable();
			this.bindingKeys.set(pin.keyId, k);
		}
		const bindings = this.config.bindings;
		if (
			new Set(bindings.map((b) => hash([b.principal.tenantId, b.request.operationId]))).size !==
				bindings.length ||
			bindings.some(
				(b) =>
					!exactRun(b.principal, b.request) ||
					sorted(b.policy.approvers).length !== b.policy.approvers.length ||
					b.policy.requiredQuorum > b.policy.approvers.length,
			)
		)
			throw unavailable();
	}
	authenticate(p: Person, w: string, r: HitlRuntimeStep, token: string): Binding {
		const b = this.config.bindings.find(
			(b) => hash(b.principal) === hash(p) && hash(b.request) === hash(r),
		);
		const secret = b ? this.secret(b.tokenEnv) : undefined;
		if (
			!b ||
			w !== r.workflowId ||
			!exactRun(p, r) ||
			!secret ||
			!/^[!-~]{32,8192}$/.test(secret) ||
			!/^[!-~]{32,8192}$/.test(token) ||
			!timingSafeEqual(secretHash(secret), secretHash(token))
		)
			throw denied();
		return b;
	}
	private policy(b: Binding) {
		return { ...b.policy, approvers: sorted(b.policy.approvers) };
	}
	createInput(b: Binding): CreateHitlApprovalInput {
		const policy = this.policy(b),
			body = { principal: b.principal, request: b.request, policy, keyId: this.projection.keyId };
		const signature = sign(
			null,
			Buffer.from(canonicalNrj8nJson(['nrj8n-f03-binding-v1', body])),
			this.projection.privateKey,
		).toString('hex');
		return {
			workflowId: b.request.workflowId,
			...policy,
			metadata: { [HITL_RUNTIME_METADATA]: { body, signature } },
		};
	}
	private inspectDecisions(
		row: ApprovalRow,
		policy: ReturnType<ConfiguredHitlRuntimeAuthority['policy']>,
	) {
		const p = row.payload;
		const created = Date.parse(p.cloudEvent.time),
			expiry = Date.parse(p.expiresAt);
		if (
			!Number.isFinite(created) ||
			!Number.isFinite(expiry) ||
			expiry - created !== policy.expiresInSeconds * 1000 ||
			p.cloudEvent.tenantid !== row.tenantId
		)
			throw invalid();
		let clock = 0,
			previous = created;
		const actors = new Set<string>();
		for (const vote of p.decisions) {
			const at = Date.parse(vote.decidedAt);
			if (
				!policy.approvers.includes(vote.actorId) ||
				actors.has(vote.actorId) ||
				!['approve', 'reject', 'escalate'].includes(vote.decision) ||
				!Number.isSafeInteger(vote.lamportClock) ||
				vote.lamportClock <= clock ||
				!Number.isFinite(at) ||
				at < previous ||
				at >= expiry
			)
				throw invalid();
			actors.add(vote.actorId);
			clock = vote.lamportClock;
			previous = at;
		}
		const derived = deriveStatus(p);
		if (
			p.lamportClock !== clock ||
			row.status !== derived.status ||
			p.quorumMet !== derived.quorum ||
			p.rejected !== derived.rejects
		)
			throw invalid();
		return { derived, expiry };
	}
	private inspect(b: Binding, row: ApprovalRow, nowMs: number) {
		const p = row.payload,
			policy = this.policy(b),
			proof = Proof.safeParse(p.metadata?.[HITL_RUNTIME_METADATA]);
		if (
			!proof.success ||
			row.tenantId !== b.principal.tenantId ||
			row.idempotencyKey !== hitlRuntimeIdempotencyKey(b.request) ||
			p.createdBy !== b.principal.actorId ||
			p.workflowId !== b.request.workflowId ||
			p.nodeId !== policy.nodeId ||
			p.title !== policy.title ||
			p.requiredQuorum !== policy.requiredQuorum ||
			hash(p.approvers) !== hash(policy.approvers) ||
			row.version !== p.decisions.length + 1 ||
			!Number.isSafeInteger(nowMs)
		)
			throw invalid();
		const key = this.bindingKeys.get(proof.data.body.keyId);
		if (
			!key ||
			hash(proof.data.body.principal) !== hash(b.principal) ||
			hash(proof.data.body.request) !== hash(b.request) ||
			hash(proof.data.body.policy) !== hash(policy) ||
			!verify(
				null,
				Buffer.from(canonicalNrj8nJson(['nrj8n-f03-binding-v1', proof.data.body])),
				key,
				Buffer.from(proof.data.signature, 'hex'),
			)
		)
			throw invalid();
		const expectedInput = {
			workflowId: b.request.workflowId,
			...policy,
			metadata: { [HITL_RUNTIME_METADATA]: proof.data },
		};
		if (
			p.requestDigest !==
			hash({ actorId: b.principal.actorId, json: canonicalNrj8nJson(expectedInput) })
		)
			throw invalid();
		const checksum =
			row.version === 1
				? sha256Canonical({
						tenantId: row.tenantId,
						idempotencyKey: row.idempotencyKey,
						status: row.status,
						payload: p,
					})
				: sha256Canonical({
						tenantId: row.tenantId,
						id: row.id,
						version: row.version,
						status: row.status,
						payload: p,
					});
		if (checksum !== row.auditChecksum) throw invalid();
		const { derived, expiry } = this.inspectDecisions(row, policy);
		const outcome =
			derived.status === 'approved'
				? 'completed'
				: derived.status === 'rejected' || nowMs >= expiry
					? 'rejected'
					: null;
		const output =
			outcome === 'completed'
				? {
						approvalId: row.id,
						version: row.version,
						status: 'approved' as const,
						auditChecksum: row.auditChecksum,
					}
				: null;
		return { outcome, output };
	}
	output(b: Binding, row: ApprovalRow, nowMs: number) {
		const result = this.inspect(b, row, nowMs);
		if (!result.output) throw denied();
		return result.output;
	}
	stepReceipt(b: Binding, row: ApprovalRow, nowMs: number) {
		const { outcome, output } = this.inspect(b, row, nowMs);
		if (outcome === null) return null;
		const r = b.request,
			receipt = {
				tenantId: r.tenantId,
				workflowId: r.workflowId,
				executionId: r.executionId,
				revision: r.revision,
				runId: r.runId,
				stepId: r.stepId,
				kind: r.kind,
				operationId: r.operationId,
				inputDigest: r.inputDigest,
				outputDigest: output ? hash(output) : null,
				outputRef: output ? 'f03-approval:' + row.id : null,
				outcome,
				receiptId: hash(['f03-receipt', row.id, row.version, row.auditChecksum, outcome]),
				keyId: this.receipt.keyId,
			};
		const bytes = Buffer.from(
			JSON.stringify([
				'nrj8n-f41-step-v1',
				receipt.tenantId,
				receipt.workflowId,
				receipt.executionId,
				receipt.revision,
				receipt.runId,
				receipt.stepId,
				receipt.kind,
				receipt.operationId,
				receipt.inputDigest,
				receipt.outputDigest,
				receipt.outputRef,
				receipt.outcome,
				receipt.receiptId,
				receipt.keyId,
			]),
			'utf8',
		);
		return { ...receipt, signatureHex: sign(null, bytes, this.receipt.privateKey).toString('hex') };
	}
	signResponse(p: Person, w: string, purpose: Purpose, request: HitlRuntimeStep, result: unknown) {
		const body = {
			principal: p,
			workflowId: w,
			purpose,
			requestDigest: hash(request),
			keyId: this.projection.keyId,
			expiresAtMs: Date.now() + 60000,
			result,
		};
		return {
			body,
			signature: sign(
				null,
				Buffer.from(canonicalNrj8nJson(['nrj8n-f03-runtime-v1', body])),
				this.projection.privateKey,
			).toString('hex'),
		};
	}
}
