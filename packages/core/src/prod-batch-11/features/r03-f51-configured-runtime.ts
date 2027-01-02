import {
	createHash,
	createPrivateKey,
	createPublicKey,
	timingSafeEqual,
	type KeyObject,
} from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import type { FeatureStateRow } from '../../prod-batch-1/db/postgres-repository';
import {
	AgentHandoffError,
	type AgentHandoffPayload,
	type CreateAgentHandoffInput,
} from './r03-f51-agent-handoff';
import {
	handoffRuntimeDigest,
	handoffRuntimeKeyId,
	handoffRuntimeOperationId,
	signHandoffRuntimeProof,
	verifyHandoffRuntimeProof,
	validateSuspendProof,
	validateHandoffRuntimeReceipt,
	type HandoffPrincipal,
	type HandoffSuspendEvidence,
	type HandoffRuntimeScope,
	type HandoffRuntimeAction,
	type HandoffRuntimeReceipt,
} from './r03-f51-runtime-protocol';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/),
	Sig = z.string().regex(/^[a-f0-9]{128}$/),
	Time = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const Principal = z.object({ tenantId: Ref, actorId: Ref }).strict();
const Source = z.enum(['r38_open_jarvis', 'r40_plane_agent']);
const SuspendBody = z
	.object({
		principal: Principal,
		sourceSystem: Source,
		agentSessionId: Ref,
		microVmId: Ref,
		checkpointRef: Ref,
		checkpointArtifactSha256: Digest,
		revision: Digest,
		suspendedAtMs: Time,
		vmStoppedAtMs: Time,
		vmStopped: z.literal(true),
		keyId: Digest,
		expiresAtMs: Time,
	})
	.strict();
export const ProviderSuspendSchema = z.object({ body: SuspendBody, signature: Sig }).strict();
export const VerifiedHandoffDecisionSchema = z
	.object({
		version: z.number().int().positive(),
		resumeAction: z.enum(['approve_and_resume', 'cancel_checkpoint']),
		reviewerNote: z.string().max(500).optional(),
	})
	.strict();
const RuntimeScope = z
	.object({
		tenantId: Ref,
		handoffId: Ref,
		sourceSystem: Source,
		agentSessionId: Ref,
		microVmId: Ref,
		checkpointRef: Ref,
		checkpointArtifactSha256: Digest,
		revision: Digest,
		checkpointDigestSha256: Digest,
		operationId: Digest,
		action: z.enum(['resume', 'cancel']),
		vmStoppedAtMs: Time,
	})
	.strict();
const Receipt = RuntimeScope.extend({
	outcome: z.enum(['resumed', 'cancelled']),
	completedAtMs: Time,
	idleVmMinutesBurned: z.number().finite().nonnegative(),
	keyId: Digest,
}).strict();
const SignedReceipt = z.object({ receipt: Receipt, signature: Sig }).strict();
const Lookup = z.discriminatedUnion('state', [
	z.object({ state: z.literal('absent') }).strict(),
	z.object({ state: z.literal('unknown') }).strict(),
	SignedReceipt.extend({ state: z.literal('found') }).strict(),
]);
const Wire = z
	.object({
		body: z
			.object({
				principal: Principal,
				purpose: Ref,
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: Time,
				result: z.unknown(),
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const Url = z
	.string()
	.max(1024)
	.refine((v) => {
		try {
			const u = new URL(v);
			return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
		} catch {
			return false;
		}
	});
const Pin = z.object({ keyId: Digest, pem: z.string().max(512), expiresAtMs: Time }).strict();
const Binding = z
	.object({
		principal: Principal,
		sourceSystem: Source,
		agentSessionId: Ref,
		microVmId: Ref,
		revision: Digest,
		registerTokenEnv: Env,
		runtimeTokenEnv: Env,
		workerActorIds: z.array(Ref).min(1).max(100),
		approverIds: z.array(Ref).min(1).max(10),
		expectedWaitMinutes: z.number().int().min(1).max(10080),
		multiStageApproval: z.boolean(),
		requiredApprovals: z.number().int().min(1).max(10),
		approvalChannel: z.enum(['web', 'slack', 'email']),
	})
	.strict();
const Config = z
	.object({
		callbackPrivateKeyEnv: Env,
		providers: z
			.array(
				z
					.object({
						sourceSystem: Source,
						base: Url,
						suspendKeys: z.array(Pin).min(1).max(20),
						transportKeys: z.array(Pin).min(1).max(20),
						receiptKeys: z.array(Pin).min(1).max(20),
					})
					.strict(),
			)
			.min(1)
			.max(2),
		bindings: z.array(Binding).min(1).max(1000),
	})
	.strict();
type Binding = z.infer<typeof Binding>;
type Provider = z.infer<typeof Config>['providers'][number];
type Row = FeatureStateRow<AgentHandoffPayload>;
export type HandoffRuntimeAccess = 'register' | 'approve' | 'worker' | 'read';
export const HANDOFF_PROVIDER_KEY_PREFIX = 'f51-provider:';
const denied = () =>
	new AgentHandoffError(
		403,
		'HANDOFF_RUNTIME_DENIED',
		'Signed checkpoint, provider or reviewer scope denied.',
	);
const unavailable = () =>
	new AgentHandoffError(
		503,
		'HANDOFF_RUNTIME_UNAVAILABLE',
		'Configured R38/R40 runtime unavailable.',
	);
const digest = (value: unknown) => handoffRuntimeDigest(value);
const secretHash = (v: string) => createHash('sha256').update(v, 'utf8').digest();
async function bounded(response: Response): Promise<unknown> {
	if (!response.body) throw unavailable();
	const r = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let total = 0;
	try {
		for (;;) {
			const item = await r.read();
			if (item.done) break;
			total += item.value.length;
			if (total > 1024 * 1024) {
				await r.cancel();
				throw unavailable();
			}
			chunks.push(item.value);
		}
		return JSON.parse(
			new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
		) as unknown;
	} finally {
		r.releaseLock();
	}
}
export class ConfiguredAgentHandoffRuntime {
	private readonly config: z.infer<typeof Config>;
	private readonly signer: KeyObject;
	private readonly signerId: string;
	private readonly keys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly nativeAcl: (
			p: HandoffPrincipal,
			action: HandoffRuntimeAccess,
		) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 2 * 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const pem = secret(this.config.callbackPrivateKeyEnv);
		if (!pem) throw unavailable();
		this.signer = createPrivateKey(pem);
		if (this.signer.asymmetricKeyType !== 'ed25519') throw unavailable();
		this.signerId = handoffRuntimeKeyId(createPublicKey(this.signer));
		const { providers, bindings } = this.config,
			seen = new Set([this.signerId]);
		for (const provider of providers)
			for (const pin of [
				...provider.suspendKeys,
				...provider.transportKeys,
				...provider.receiptKeys,
			]) {
				if (seen.has(pin.keyId) || !pin.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const pub = createPublicKey(pin.pem);
				if (pub.asymmetricKeyType !== 'ed25519' || handoffRuntimeKeyId(pub) !== pin.keyId)
					throw unavailable();
				seen.add(pin.keyId);
				this.keys.set(pin.keyId, pub);
			}
		if (
			new Set(providers.map((p) => p.sourceSystem)).size !== providers.length ||
			new Set(
				bindings.map((b) =>
					digest([b.principal.tenantId, b.sourceSystem, b.agentSessionId, b.microVmId, b.revision]),
				),
			).size !== bindings.length ||
			bindings.some(
				(b) =>
					!providers.some((p) => p.sourceSystem === b.sourceSystem) ||
					b.registerTokenEnv === b.runtimeTokenEnv ||
					new Set(b.approverIds).size !== b.approverIds.length ||
					b.requiredApprovals > b.approverIds.length ||
					(b.multiStageApproval ? b.requiredApprovals < 2 : b.requiredApprovals !== 1) ||
					(b.expectedWaitMinutes < 15 && !b.multiStageApproval),
			)
		)
			throw unavailable();
	}
	private binding(body: z.infer<typeof SuspendBody>) {
		return this.config.bindings.find(
			(b) =>
				digest(b.principal) === digest(body.principal) &&
				b.sourceSystem === body.sourceSystem &&
				b.agentSessionId === body.agentSessionId &&
				b.microVmId === body.microVmId &&
				b.revision === body.revision,
		);
	}
	private provider(b: Binding) {
		const result = this.config.providers.find((p) => p.sourceSystem === b.sourceSystem);
		if (!result) throw unavailable();
		return result;
	}
	private policy(b: Binding) {
		const provider = this.provider(b);
		return {
			callbackUrl: new URL(provider.base.replace(/\/$/, '') + '/handoff/callback').toString(),
			expectedWaitMinutes: b.expectedWaitMinutes,
			multiStageApproval: b.multiStageApproval,
			requiredApprovals: b.requiredApprovals,
			approvalChannel: b.approvalChannel,
			approverIds: [...b.approverIds].sort(),
		};
	}
	private pin(records: Array<z.infer<typeof Pin>>, id: string, now = Date.now()) {
		return records.some((k) => k.keyId === id && k.expiresAtMs > now)
			? this.keys.get(id)
			: undefined;
	}
	private verifySuspend(b: Binding, evidence: HandoffSuspendEvidence) {
		const body = evidence.proof.body,
			provider = this.provider(b),
			key = this.pin(provider.suspendKeys, body.keyId, evidence.registeredAtMs);
		if (!key || digest(this.policy(b)) !== digest(evidence.policy)) throw denied();
		try {
			validateSuspendProof(evidence.proof, key, evidence.registeredAtMs);
		} catch {
			throw denied();
		}
	}
	async register(raw: z.input<typeof ProviderSuspendSchema>, token: string, nowMs = Date.now()) {
		const proof = ProviderSuspendSchema.parse(raw),
			body = proof.body,
			b = this.binding(body),
			secret = b ? this.secret(b.registerTokenEnv) : undefined;
		if (
			!b ||
			!secret ||
			!/^[!-~]{32,8192}$/.test(secret) ||
			!/^[!-~]{32,8192}$/.test(token) ||
			!timingSafeEqual(secretHash(secret), secretHash(token)) ||
			!(await this.nativeAcl(body.principal, 'register'))
		)
			throw denied();
		for (const actorId of b.approverIds)
			if (!(await this.nativeAcl({ tenantId: body.principal.tenantId, actorId }, 'approve')))
				throw denied();
		const evidence = { proof, policy: this.policy(b), registeredAtMs: nowMs };
		this.verifySuspend(b, evidence);
		const { checkpointRef, checkpointArtifactSha256, revision } = body,
			policy = evidence.policy;
		const input: CreateAgentHandoffInput = {
			agentSessionId: body.agentSessionId,
			microVmId: body.microVmId,
			sourceSystem: body.sourceSystem,
			checkpointStateJson: canonicalNrj8nJson({
				checkpointRef,
				checkpointArtifactSha256,
				revision,
			}),
			expectedWaitMinutes: policy.expectedWaitMinutes,
			multiStageApproval: policy.multiStageApproval,
			requiredApprovals: policy.requiredApprovals,
			approvalChannel: policy.approvalChannel,
			callbackUrl: policy.callbackUrl,
		};
		return {
			principal: body.principal,
			input,
			evidence,
			idempotencyKey:
				HANDOFF_PROVIDER_KEY_PREFIX +
				digest([
					body.principal.tenantId,
					body.sourceSystem,
					body.agentSessionId,
					body.microVmId,
					revision,
				]),
		};
	}
	private evidence(p: HandoffPrincipal, row: Row) {
		const evidence = row.payload.providerEvidence,
			b = evidence ? this.binding(evidence.proof.body) : undefined;
		if (
			!evidence ||
			!b ||
			row.tenantId !== p.tenantId ||
			row.tenantId !== b.principal.tenantId ||
			row.payload.agentSessionId !== b.agentSessionId ||
			row.payload.microVmId !== b.microVmId ||
			row.payload.createdBy !== b.principal.actorId ||
			row.payload.sourceSystem !== b.sourceSystem ||
			row.payload.callbackUrl !== evidence.policy.callbackUrl ||
			row.payload.requiredApprovals !== evidence.policy.requiredApprovals ||
			row.payload.approvalActorIds.some((id) => !evidence.policy.approverIds.includes(id))
		)
			throw denied();
		this.verifySuspend(b, evidence);
		return { b, evidence };
	}
	async authorize(p: HandoffPrincipal, row: Row, action: HandoffRuntimeAccess) {
		const { b } = this.evidence(p, row);
		const allowed =
			action === 'approve'
				? b.approverIds.includes(p.actorId)
				: action === 'worker'
					? b.workerActorIds.includes(p.actorId)
					: action === 'register'
						? b.principal.actorId === p.actorId
						: b.principal.actorId === p.actorId ||
							b.approverIds.includes(p.actorId) ||
							b.workerActorIds.includes(p.actorId);
		return allowed && (await this.nativeAcl(p, action));
	}
	async visibleBindings(p: HandoffPrincipal) {
		if (!(await this.nativeAcl(p, 'read'))) return [];
		return this.config.bindings
			.filter(
				(b) =>
					b.principal.tenantId === p.tenantId &&
					(b.principal.actorId === p.actorId ||
						b.approverIds.includes(p.actorId) ||
						b.workerActorIds.includes(p.actorId)),
			)
			.map((b) => ({
				sourceSystem: b.sourceSystem,
				agentSessionId: b.agentSessionId,
				revision: b.revision,
			}));
	}
	async authorizeWorker(p: HandoffPrincipal) {
		return (
			this.config.bindings.some(
				(b) => b.principal.tenantId === p.tenantId && b.workerActorIds.includes(p.actorId),
			) && (await this.nativeAcl(p, 'worker'))
		);
	}
	private makeScope(
		row: Row,
		evidence: HandoffSuspendEvidence,
		action: HandoffRuntimeAction,
	): HandoffRuntimeScope {
		const b = evidence.proof.body;
		return {
			tenantId: row.tenantId,
			handoffId: row.id,
			sourceSystem: b.sourceSystem,
			agentSessionId: b.agentSessionId,
			microVmId: b.microVmId,
			checkpointRef: b.checkpointRef,
			checkpointArtifactSha256: b.checkpointArtifactSha256,
			revision: b.revision,
			checkpointDigestSha256: row.payload.checkpointDigestSha256,
			operationId: handoffRuntimeOperationId(
				row.tenantId,
				row.id,
				row.payload.checkpointDigestSha256,
				action,
			),
			action,
			vmStoppedAtMs: b.vmStoppedAtMs,
		};
	}
	async verifyStoredReceipt(
		p: HandoffPrincipal,
		row: Row,
		receipt: HandoffRuntimeReceipt,
		signature: string,
	) {
		const { b, evidence } = this.evidence(p, row);
		if (!(await this.authorize(p, row, 'read')) || row.payload.status !== receipt.outcome)
			throw denied();
		const key = this.pin(this.provider(b).receiptKeys, receipt.keyId, receipt.completedAtMs);
		if (!key) throw denied();
		try {
			return validateHandoffRuntimeReceipt(
				receipt,
				this.makeScope(row, evidence, receipt.action),
				signature,
				key,
				Date.now(),
			);
		} catch {
			throw denied();
		}
	}
	async scope(
		p: HandoffPrincipal,
		row: Row,
		action: HandoffRuntimeAction,
	): Promise<HandoffRuntimeScope> {
		if (!(await this.authorize(p, row, 'worker'))) throw denied();
		const { evidence } = this.evidence(p, row);
		if (action === 'resume') {
			if (
				row.payload.status !== 'resume_requested' ||
				new Set(row.payload.approvalActorIds).size < evidence.policy.requiredApprovals
			)
				throw denied();
			for (const actorId of row.payload.approvalActorIds)
				if (!(await this.nativeAcl({ tenantId: row.tenantId, actorId }, 'approve'))) throw denied();
		} else if (
			row.payload.status !== 'cancelled' ||
			!row.payload.providerDecisionActorId ||
			!evidence.policy.approverIds.includes(row.payload.providerDecisionActorId) ||
			!(await this.nativeAcl(
				{ tenantId: row.tenantId, actorId: row.payload.providerDecisionActorId },
				'approve',
			))
		)
			throw denied();
		return this.makeScope(row, evidence, action);
	}
	private async request(p: HandoffPrincipal, b: Binding, purpose: string, request: unknown) {
		const provider = this.provider(b),
			token = this.secret(b.runtimeTokenEnv);
		if (!token || !/^[!-~]{32,8192}$/.test(token)) throw unavailable();
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), purpose === 'handoff/callback' ? 15000 : 5000);
		try {
			const response = await this.transport(provider.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: {
					Authorization: 'Bearer ' + token,
					'Content-Type': 'application/json',
					Accept: 'application/json',
					'Cache-Control': 'no-store',
				},
				body: canonicalNrj8nJson({ principal: p, request }),
				redirect: 'error',
				signal: ctrl.signal,
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const wire = Wire.parse(await bounded(response)),
				body = wire.body,
				key = this.pin(provider.transportKeys, body.keyId);
			if (
				!key ||
				digest(body.principal) !== digest(p) ||
				body.purpose !== purpose ||
				body.requestDigest !== digest(request) ||
				body.expiresAtMs <= Date.now() ||
				body.expiresAtMs > Date.now() + 60000 ||
				!verifyHandoffRuntimeProof('nrj8n-f51-runtime-v1', body, wire.signature, key)
			)
				throw denied();
			return body.result;
		} catch (e) {
			if (e instanceof AgentHandoffError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	private verifyReceipt(
		b: Binding,
		scope: HandoffRuntimeScope,
		receipt: HandoffRuntimeReceipt,
		signature: string,
	) {
		const key = this.pin(this.provider(b).receiptKeys, receipt.keyId);
		if (!key) throw denied();
		try {
			return validateHandoffRuntimeReceipt(receipt, scope, signature, key, Date.now());
		} catch {
			throw denied();
		}
	}
	async lookup(p: HandoffPrincipal, row: Row, scope: HandoffRuntimeScope) {
		const { b } = this.evidence(p, row);
		if (digest(await this.scope(p, row, scope.action)) !== digest(scope)) throw denied();
		const result = Lookup.parse(await this.request(p, b, 'handoff/lookup', scope));
		if (result.state === 'found') this.verifyReceipt(b, scope, result.receipt, result.signature);
		return result;
	}
	async execute(p: HandoffPrincipal, row: Row, scope: HandoffRuntimeScope) {
		const { b } = this.evidence(p, row);
		if (digest(await this.scope(p, row, scope.action)) !== digest(scope)) throw denied();
		const capability = z
			.object({ idempotent: z.literal(true) })
			.strict()
			.safeParse(await this.request(p, b, 'handoff/idempotency', scope));
		if (!capability.success) throw unavailable();
		const body = {
			principal: p,
			scope,
			approvalDigest: digest({
				version: row.version,
				approvers: [...row.payload.approvalActorIds].sort(),
				decisionActorId: row.payload.providerDecisionActorId ?? null,
				status: row.payload.status,
			}),
			expiresAtMs: Date.now() + 60000,
			keyId: this.signerId,
		};
		const token = {
			body,
			signature: signHandoffRuntimeProof('nrj8n-f51-callback-v1', body, this.signer),
		};
		const result = SignedReceipt.parse(
			await this.request(p, b, 'handoff/callback', { scope, token }),
		);
		this.verifyReceipt(b, scope, result.receipt, result.signature);
		return result;
	}
}
