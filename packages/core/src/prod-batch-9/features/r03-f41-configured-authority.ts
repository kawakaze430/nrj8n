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
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	DurableExecutionError,
	type DurableAuthority,
	type CreateDurableExecutionInput,
} from './r03-f41-durable-execution';
import {
	journalHash,
	normalizeDurablePlan,
	verifyStepReceipt,
	type DurablePlan,
	type DurableStep,
	type StepReceipt,
} from './r03-f41-journal';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/),
	Sig = z.string().regex(/^[a-f0-9]{128}$/);
export const DurableJournalPrincipalSchema = z.object({ tenantId: Ref, actorId: Ref }).strict();
export type DurableJournalPrincipal = z.infer<typeof DurableJournalPrincipalSchema>;
type Action = 'start' | 'execute' | 'read';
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
const Key = z
	.object({ keyId: Digest, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Plan = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		executionId: Ref,
		revision: Digest,
		initialInputRef: Ref,
		initialInputDigest: Digest,
		steps: z
			.array(
				z
					.object({
						stepId: Ref,
						dependsOn: z.array(Ref).max(64),
						kind: z.enum(['pure', 'external', 'approval']),
						adapterRef: Ref,
					})
					.strict(),
			)
			.min(1)
			.max(250),
	})
	.strict();
const Receipt = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		executionId: Ref,
		revision: Digest,
		runId: Digest,
		stepId: Ref,
		kind: z.enum(['pure', 'external', 'approval']),
		operationId: Digest,
		inputDigest: Digest,
		outputDigest: Digest.nullable(),
		outputRef: Ref.nullable(),
		outcome: z.enum(['completed', 'failed', 'rejected']),
		receiptId: Ref,
		keyId: Digest,
		signatureHex: Sig,
	})
	.strict();
const SourceInput = z
	.object({ inputRef: Ref, inputDigest: Digest, input: z.record(z.string(), z.unknown()) })
	.strict();
const Input = z.object({ inputRef: Ref, inputDigest: Digest }).strict(),
	Lookup = z.discriminatedUnion('state', [
		z.object({ state: z.literal('found'), receipt: Receipt }).strict(),
		z.object({ state: z.literal('absent') }).strict(),
		z.object({ state: z.literal('unknown') }).strict(),
	]);
const Decision = z.object({ idempotent: z.boolean() }).strict();
const Config = z
	.object({
		journalPrivateKeyEnv: Env,
		source: z.object({ base: Url, keys: z.array(Key).min(1).max(20) }).strict(),
		runtime: z
			.object({
				base: Url,
				tokenEnv: Env,
				keys: z.array(Key).min(1).max(20),
				receiptKeys: z.array(Key).min(1).max(30),
			})
			.strict(),
		approval: z
			.object({
				base: Url,
				keys: z.array(Key).min(1).max(20),
				receiptKeys: z.array(Key).min(1).max(30),
			})
			.strict()
			.optional(),
		bindings: z
			.array(
				z
					.object({
						tenantId: Ref,
						workflowId: Ref,
						revisions: z.array(Digest).min(1).max(100),
						sourceTokenEnv: Env,
						registrationTokenEnv: Env,
						replayTokenEnv: Env.optional(),
						approvalTokenEnv: Env.optional(),
						grants: z
							.array(
								z
									.object({
										actorId: Ref,
										actions: z
											.array(z.enum(['start', 'execute', 'read']))
											.min(1)
											.max(3),
									})
									.strict(),
							)
							.max(500),
					})
					.strict(),
			)
			.max(200),
	})
	.strict();
const Wire = z
	.object({
		body: z
			.object({
				principal: DurableJournalPrincipalSchema,
				workflowId: Ref,
				purpose: Ref,
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const Registration = z
	.object({ executionId: Ref, revision: Digest, planDigest: Digest, operationId: Digest })
	.strict();
export const DurableJournalRegistrationSchema = z
	.object({ principal: DurableJournalPrincipalSchema, workflowId: Ref, request: Registration })
	.strict();
export const DurableJournalStatusSchema = z
	.object({
		principal: DurableJournalPrincipalSchema,
		workflowId: Ref,
		request: Registration.extend({ runId: Digest }).strict(),
	})
	.strict();
export const durableJournalRegistrationId = (
	p: DurableJournalPrincipal,
	workflowId: string,
	executionId: string,
	revision: string,
) => journalHash(['f01-f41-register-v1', p.tenantId, workflowId, executionId, revision]);
export const durableJournalRunId = (
	p: DurableJournalPrincipal,
	workflowId: string,
	executionId: string,
) => journalHash(['f41-run', p.tenantId, workflowId, executionId]);
const denied = () =>
	new DurableExecutionError(
		403,
		'DURABLE_NATIVE_DENIED',
		'Native journal, workflow or runtime scope denied.',
	);
const unavailable = () =>
	new DurableExecutionError(
		503,
		'DURABLE_NATIVE_UNAVAILABLE',
		'Native plan source or runtime provider unavailable.',
	);
const keyId = (k: KeyObject) => {
	if (k.type !== 'public' || k.asymmetricKeyType !== 'ed25519') throw unavailable();
	return createHash('sha256')
		.update(k.export({ format: 'der', type: 'spki' }))
		.digest('hex');
};
const hashSecret = (v: string) => createHash('sha256').update(v).digest();
async function readJson(response: Response) {
	if (!response.body) throw unavailable();
	let size = 0;
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	try {
		for (;;) {
			const entry = await reader.read();
			if (entry.done) break;
			size += entry.value.length;
			if (size > 2 * 1024 * 1024) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(entry.value);
		}
	} finally {
		reader.releaseLock();
	}
	return JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
	) as unknown;
}
type StepRequest = Parameters<DurableAuthority['lookupStep']>[1];
type Dependencies = Parameters<DurableAuthority['resolveInput']>[3];
/** F01-owned plan source and independent idempotent runtime. This adapter must
 * never invent a source plan, an absent receipt, or an executed side effect. */
export class ConfiguredDurableJournalAuthority implements DurableAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly journalKey: KeyObject;
	private readonly journalKeyId: string;
	private readonly sourceKeys = new Map<string, KeyObject>();
	private readonly runtimeKeys = new Map<string, KeyObject>();
	private readonly receiptKeys = new Map<string, KeyObject>();
	private readonly approvalKeys = new Map<string, KeyObject>();
	private readonly approvalReceiptKeys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly nativeAcl: (
			p: DurableJournalPrincipal,
			workflowId: string,
			action: Action,
		) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const pem = secret(this.config.journalPrivateKeyEnv);
		if (!pem) throw unavailable();
		this.journalKey = createPrivateKey(pem);
		this.journalKeyId = keyId(createPublicKey(this.journalKey));
		const seen = new Set([this.journalKeyId]);
		for (const [records, map] of [
			[this.config.source.keys, this.sourceKeys],
			[this.config.runtime.keys, this.runtimeKeys],
			[this.config.runtime.receiptKeys, this.receiptKeys],
			[this.config.approval?.keys ?? [], this.approvalKeys],
			[this.config.approval?.receiptKeys ?? [], this.approvalReceiptKeys],
		] as const) {
			for (const k of records) {
				if (seen.has(k.keyId) || !k.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const pub = createPublicKey(k.pem);
				if (keyId(pub) !== k.keyId) throw unavailable();
				seen.add(k.keyId);
				map.set(k.keyId, pub);
			}
		}
		const bindings = this.config.bindings;
		if (
			new Set(bindings.map((b) => journalHash([b.tenantId, b.workflowId]))).size !==
				bindings.length ||
			bindings.some(
				(b) =>
					new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length ||
					new Set(b.revisions).size !== b.revisions.length,
			)
		)
			throw unavailable();
	}
	private binding(p: DurableJournalPrincipal, workflowId: string) {
		return this.config.bindings.find(
			(b) => b.tenantId === p.tenantId && b.workflowId === workflowId,
		);
	}
	private grant(p: DurableJournalPrincipal, w: string, a: Action) {
		return (
			this.binding(p, w)?.grants.some((g) => g.actorId === p.actorId && g.actions.includes(a)) ===
			true
		);
	}
	async authorize(p: DurableJournalPrincipal, w: string, a: Action) {
		return this.grant(p, w, a) && (await this.nativeAcl(p, w, a));
	}
	async canDispatchTenant(p: DurableJournalPrincipal) {
		for (const b of this.config.bindings)
			if (
				b.tenantId === p.tenantId &&
				this.grant(p, b.workflowId, 'execute') &&
				(await this.nativeAcl(p, b.workflowId, 'execute'))
			)
				return true;
		return false;
	}
	private assertRevision(p: DurableJournalPrincipal, w: string, revision: string) {
		const b = this.binding(p, w);
		if (!b?.revisions.includes(revision)) throw denied();
		return b;
	}
	authenticateRegistration(p: DurableJournalPrincipal, w: string, revision: string, token: string) {
		const b = this.assertRevision(p, w, revision),
			secret = this.secret(b.registrationTokenEnv);
		if (
			!b.grants.some((g) => g.actorId === p.actorId) ||
			!secret ||
			secret.length < 32 ||
			token.length > 8192 ||
			!timingSafeEqual(hashSecret(secret), hashSecret(token))
		)
			throw denied();
	}
	authenticateReplay(p: DurableJournalPrincipal, w: string, revision: string, token: string) {
		const b = this.assertRevision(p, w, revision),
			secret = b.replayTokenEnv ? this.secret(b.replayTokenEnv) : undefined;
		if (
			!this.grant(p, w, 'read') ||
			!secret ||
			!/^[!-~]{32,8192}$/.test(secret) ||
			token.length > 8192 ||
			!timingSafeEqual(hashSecret(secret), hashSecret(token))
		)
			throw denied();
	}
	signProjection(
		p: DurableJournalPrincipal,
		w: string,
		purpose: 'plan/register' | 'run/status' | 'replay/journal',
		request: unknown,
		result: unknown,
	) {
		const body = {
			principal: p,
			workflowId: w,
			purpose,
			requestDigest: journalHash(request),
			keyId: this.journalKeyId,
			expiresAtMs: Date.now() + 60000,
			result,
		};
		return {
			body,
			signature: sign(
				null,
				Buffer.from(canonicalNrj8nJson(['nrj8n-f41-journal-v1', body])),
				this.journalKey,
			).toString('hex'),
		};
	}
	private transportKey(service: 'source' | 'runtime' | 'approval', id: string) {
		const keys =
				service === 'source'
					? this.sourceKeys
					: service === 'approval'
						? this.approvalKeys
						: this.runtimeKeys,
			config = this.config[service];
		return config?.keys.some((k) => k.keyId === id && k.expiresAtMs > Date.now())
			? keys.get(id)
			: undefined;
	}
	private async request(
		service: 'source' | 'runtime' | 'approval',
		p: DurableJournalPrincipal,
		w: string,
		revision: string,
		purpose: string,
		request: unknown,
	) {
		const b = this.assertRevision(p, w, revision),
			config = this.config[service],
			tokenName =
				service === 'source'
					? b.sourceTokenEnv
					: service === 'approval'
						? b.approvalTokenEnv
						: this.config.runtime.tokenEnv;
		const token = tokenName ? this.secret(tokenName) : undefined;
		if (!config) throw unavailable();
		if (!token || !/^[!-~]{32,8192}$/.test(token)) throw unavailable();
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), service === 'source' ? 5000 : 15000),
			requestDigest = journalHash(request);
		try {
			const response = await this.transport(config.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: {
					Authorization: 'Bearer ' + token,
					'Content-Type': 'application/json',
					Accept: 'application/json',
					'Cache-Control': 'no-store',
				},
				body: canonicalNrj8nJson({ principal: p, workflowId: w, request }),
				redirect: 'error',
				signal: ctrl.signal,
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const wire = Wire.parse(await readJson(response)),
				body = wire.body,
				key = this.transportKey(service, body.keyId);
			if (
				!key ||
				journalHash(body.principal) !== journalHash(p) ||
				body.workflowId !== w ||
				body.purpose !== purpose ||
				body.requestDigest !== requestDigest ||
				body.expiresAtMs <= Date.now() ||
				body.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(
						canonicalNrj8nJson([
							service === 'source'
								? 'nrj8n-f01-source-v1'
								: service === 'approval'
									? 'nrj8n-f03-runtime-v1'
									: 'nrj8n-f41-runtime-v1',
							body,
						]),
					),
					key,
					Buffer.from(wire.signature, 'hex'),
				)
			)
				throw denied();
			return body.result;
		} catch (e) {
			if (e instanceof DurableExecutionError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async readPlan(
		p: DurableJournalPrincipal,
		input: CreateDurableExecutionInput,
	): Promise<DurablePlan> {
		if (!input.revision || !(await this.authorize(p, input.workflowId, 'start'))) throw denied();
		const raw = Plan.parse(
			await this.request('source', p, input.workflowId, input.revision, 'plan/read', {
				executionId: input.executionId,
				revision: input.revision,
			}),
		);
		const plan = normalizeDurablePlan(raw);
		if (
			plan.tenantId !== p.tenantId ||
			plan.workflowId !== input.workflowId ||
			plan.executionId !== input.executionId ||
			plan.revision !== input.revision ||
			(input.expectedPlanDigest && journalHash(plan) !== input.expectedPlanDigest)
		)
			throw denied();
		if (
			plan.steps.some((step) => step.kind === 'approval') &&
			(!this.config.approval || !this.binding(p, input.workflowId)?.approvalTokenEnv)
		)
			throw unavailable();
		return plan;
	}
	async resolveInput(
		p: DurableJournalPrincipal,
		plan: DurablePlan,
		step: DurableStep,
		dependencies: Dependencies,
	) {
		if (plan.tenantId !== p.tenantId || !(await this.authorize(p, plan.workflowId, 'execute')))
			throw denied();
		const current = plan.steps.find((s) => s.stepId === step.stepId);
		if (
			!current ||
			journalHash(current) !== journalHash(step) ||
			dependencies.length !== step.dependsOn.length ||
			step.dependsOn.some((id, i) => dependencies[i]?.stepId !== id)
		)
			throw denied();
		// Initial input is independently fetched from F01 by exact opaque
		// ref/digest, never supplied by an API caller or embedded in the plan.
		let initial: unknown = null;
		if (dependencies.length === 0) {
			const request = {
				executionId: plan.executionId,
				revision: plan.revision,
				inputRef: plan.initialInputRef,
				inputDigest: plan.initialInputDigest,
			};
			const value = SourceInput.parse(
				await this.request('source', p, plan.workflowId, plan.revision, 'input/read', request),
			);
			if (
				value.inputRef !== plan.initialInputRef ||
				value.inputDigest !== plan.initialInputDigest ||
				journalHash(value.input) !== plan.initialInputDigest
			)
				throw denied();
			initial = value;
		}
		const identity = {
			tenantId: plan.tenantId,
			workflowId: plan.workflowId,
			executionId: plan.executionId,
			revision: plan.revision,
			step,
			dependencies,
			initial,
		};
		return Input.parse(
			await this.request(
				'runtime',
				p,
				plan.workflowId,
				plan.revision,
				'step/resolve-input',
				identity,
			),
		);
	}
	private checkStep(p: DurableJournalPrincipal, r: StepRequest) {
		this.assertRevision(p, r.workflowId, r.revision);
		if (
			p.tenantId !== r.tenantId ||
			r.runId !== durableJournalRunId(p, r.workflowId, r.executionId) ||
			r.operationId !== journalHash(['f41-step', r.runId, r.stepId]) ||
			!this.grant(p, r.workflowId, 'execute')
		)
			throw denied();
	}
	async canExecuteIdempotently(p: DurableJournalPrincipal, r: StepRequest) {
		this.checkStep(p, r);
		return Decision.parse(
			await this.request(
				r.kind === 'approval' ? 'approval' : 'runtime',
				p,
				r.workflowId,
				r.revision,
				'step/idempotency',
				r,
			),
		).idempotent;
	}
	private async checkReceipt(p: DurableJournalPrincipal, r: StepRequest, receipt: StepReceipt) {
		const signer = await this.resolveSigner(p, r, receipt.keyId);
		if (!signer) throw denied();
		return verifyStepReceipt(
			receipt,
			{
				tenantId: r.tenantId,
				workflowId: r.workflowId,
				executionId: r.executionId,
				revision: r.revision,
				runId: r.runId,
				stepId: r.stepId,
				kind: r.kind,
				operationId: r.operationId,
				inputDigest: r.inputDigest,
			},
			signer,
		);
	}
	async lookupStep(
		p: DurableJournalPrincipal,
		r: StepRequest,
	): Promise<Awaited<ReturnType<DurableAuthority['lookupStep']>>> {
		this.checkStep(p, r);
		try {
			const result = Lookup.parse(
				await this.request(
					r.kind === 'approval' ? 'approval' : 'runtime',
					p,
					r.workflowId,
					r.revision,
					'step/lookup',
					r,
				),
			);
			if (result.state === 'found') await this.checkReceipt(p, r, result.receipt);
			return result;
		} catch {
			return { state: 'unknown' };
		}
	}
	async executeStep(p: DurableJournalPrincipal, r: StepRequest) {
		this.checkStep(p, r);
		// Even pure adapters are mapped to a verified, constrained runtime
		// capability. Idempotency is not assumed from the caller's node label.
		if (!(await this.canExecuteIdempotently(p, r))) throw unavailable();
		const result = await this.request(
			r.kind === 'approval' ? 'approval' : 'runtime',
			p,
			r.workflowId,
			r.revision,
			'step/execute',
			r,
		);
		if (r.kind === 'approval' && result === null) return null;
		return await this.checkReceipt(p, r, Receipt.parse(result));
	}
	async resolveSigner(p: DurableJournalPrincipal, r: StepRequest, id: string) {
		this.checkStep(p, r);
		const records =
				r.kind === 'approval' ? this.config.approval?.receiptKeys : this.config.runtime.receiptKeys,
			keys = r.kind === 'approval' ? this.approvalReceiptKeys : this.receiptKeys;
		return records?.some((k) => k.keyId === id && k.expiresAtMs > Date.now())
			? (keys.get(id) ?? null)
			: null;
	}
}
