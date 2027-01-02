import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	ShadowEvalError,
	type ShadowEvalAuthority,
	type ShadowSnapshot,
	type ShadowPromotionEvidence,
	type ShadowMeasuredEvidence,
} from './r03-f46-shadow-eval';
import {
	ConfiguredShadowCanonicalPromotion,
	ShadowPromotionConfigSchema,
} from './r03-f46-canonical-promotion';
import {
	type ShadowContext,
	type ShadowReceipt,
	verifyShadowReceipt,
} from './r03-f46-shadow-evidence';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/),
	Sig = z.string().regex(/^[a-f0-9]{128}$/);
const Principal = z.object({ tenantId: Ref, actorId: Ref }).strict(),
	Action = z.enum(['create', 'read', 'replay', 'promote', 'reject']);
type Principal = z.infer<typeof Principal>;
type Action = z.infer<typeof Action>;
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
	.object({ keyId: Ref, pem: z.string().min(1).max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Transport = z
	.object({ base: Url, tokenEnv: Env, keys: z.array(Key).min(1).max(20) })
	.strict();
const Config = z
	.object({
		capture: Transport,
		sandbox: Transport,
		receiptKeys: z.array(Key).min(1).max(30),
		promotion: ShadowPromotionConfigSchema.optional(),
		bindings: z
			.array(
				z
					.object({
						tenantId: Ref,
						workflowId: Ref,
						evidenceTokenEnv: Env.optional(),
						grants: z
							.array(z.object({ actorId: Ref, actions: z.array(Action).min(1).max(5) }).strict())
							.max(500),
					})
					.strict(),
			)
			.max(200),
	})
	.strict();
const Signed = z
	.object({
		body: z
			.object({
				service: z.enum(['capture', 'sandbox']),
				principal: Principal,
				workflowId: Ref,
				purpose: Ref,
				requestDigest: Digest,
				keyId: Ref,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const Metrics = z
	.object({
		latencyMs: z.number().int().min(0).max(3600000),
		costMicros: z.number().int().min(0).max(1000000000000),
		tokens: z.number().int().min(0).max(100000000),
		jsonValid: z.boolean(),
		qualityBps: z.number().int().min(0).max(10000),
	})
	.strict();
const Snapshot = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		baselineRevision: Digest,
		candidateRevision: Digest,
		snapshotId: Ref,
		cases: z
			.array(
				z
					.object({ eventId: Ref, captureDigest: Digest, inputRef: Ref, baseline: Metrics })
					.strict(),
			)
			.length(1000),
	})
	.strict();
const Receipt = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		baselineRevision: Digest,
		candidateRevision: Digest,
		runId: Ref,
		eventId: Ref,
		captureDigest: Digest,
		operationId: Digest,
		signerKeyId: Ref,
		outputDigest: Digest,
		metrics: Metrics,
		policy: z.literal('deny-external-writes'),
		credentials: z.literal('stub-only'),
		externalWrites: z.number().int().min(0).max(1000000),
		blockedWrites: z.number().int().min(0).max(1000000),
	})
	.strict();
const SignedReceipt = z.object({ receipt: Receipt, signature: Sig }).strict();
const Lookup = z.discriminatedUnion('state', [
	z.object({ state: z.literal('absent') }).strict(),
	z.object({ state: z.literal('unknown') }).strict(),
	z.object({ state: z.literal('complete'), receipt: Receipt, signature: Sig }).strict(),
]);
const hash = (v: unknown) => createHash('sha256').update(canonicalNrj8nJson(v)).digest('hex');
const unavailable = () =>
	new ShadowEvalError(
		503,
		'SHADOW_AUTHORITY_UNAVAILABLE',
		'Native capture or sandbox authority unavailable.',
	);
const denied = () =>
	new ShadowEvalError(
		403,
		'SHADOW_AUTHORITY_DENIED',
		'Native shadow authority denied the exact scope.',
	);
function publicId(key: KeyObject) {
	if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') throw unavailable();
	return createHash('sha256')
		.update(key.export({ type: 'spki', format: 'der' }))
		.digest('hex');
}
async function readBody(r: Response) {
	if (!r.body) throw unavailable();
	let size = 0;
	const reader = r.body.getReader(),
		chunks: Uint8Array[] = [];
	try {
		for (;;) {
			const row = await reader.read();
			if (row.done) break;
			size += row.value.length;
			if (size > 2 * 1024 * 1024) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(row.value);
		}
	} finally {
		reader.releaseLock();
	}
	return JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
	) as unknown;
}
/** Independent signed production-capture and isolated sandbox contracts.
 * Native ACL and pinned server grants are both required. No caller-provided
 * baseline, quality score, output or permission can become evidence. */
export class ConfiguredShadowEvalAuthority implements ShadowEvalAuthority {
	private readonly config: z.infer<typeof Config>;
	readonly canonicalPromotion?: ConfiguredShadowCanonicalPromotion;
	private readonly captureKeys = new Map<string, KeyObject>();
	private readonly sandboxKeys = new Map<string, KeyObject>();
	private readonly receiptKeys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly nativeAcl: (
			p: Principal,
			workflowId: string,
			action: Action,
		) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const ids = new Set<string>(),
			fingerprints = new Set<string>();
		for (const [records, map] of [
			[this.config.capture.keys, this.captureKeys],
			[this.config.sandbox.keys, this.sandboxKeys],
			[this.config.receiptKeys, this.receiptKeys],
		] as const) {
			for (const k of records) {
				if (!k.pem.startsWith('-----BEGIN PUBLIC KEY-----') || ids.has(k.keyId))
					throw unavailable();
				const key = createPublicKey(k.pem),
					fp = publicId(key);
				if (fingerprints.has(fp) || k.keyId !== fp) throw unavailable();
				ids.add(k.keyId);
				fingerprints.add(fp);
				map.set(k.keyId, key);
			}
		}
		const bindings = this.config.bindings;
		if (
			new Set(bindings.map((b) => hash([b.tenantId, b.workflowId]))).size !== bindings.length ||
			bindings.some((b) => new Set(b.grants.map((g) => g.actorId)).size !== b.grants.length)
		)
			throw unavailable();
		if (this.config.promotion)
			this.canonicalPromotion = new ConfiguredShadowCanonicalPromotion(
				this.config.promotion,
				this.secret,
				async (p, w) => await this.authorize(p, w, 'promote'),
				this.transport,
				fingerprints,
			);
	}
	private grant(p: Principal, workflowId: string, action: Action) {
		return (
			this.config.bindings
				.find((b) => b.tenantId === p.tenantId && b.workflowId === workflowId)
				?.grants.some((g) => g.actorId === p.actorId && g.actions.includes(action)) === true
		);
	}
	async authorize(p: Principal, workflowId: string, action: Action) {
		return this.grant(p, workflowId, action) && (await this.nativeAcl(p, workflowId, action));
	}
	async canPromoteTenant(p: Principal) {
		if (!this.canonicalPromotion) return false;
		for (const b of this.config.bindings)
			if (
				b.tenantId === p.tenantId &&
				this.grant(p, b.workflowId, 'promote') &&
				(await this.nativeAcl(p, b.workflowId, 'promote'))
			)
				return true;
		return false;
	}
	authenticateEvidence(p: Principal, workspaceId: string, workflowId: string, token: string) {
		const binding = this.config.bindings.find(
			(b) => b.tenantId === p.tenantId && b.tenantId === workspaceId && b.workflowId === workflowId,
		);
		if (
			!this.canonicalPromotion ||
			!binding?.evidenceTokenEnv ||
			!this.grant(p, workflowId, 'read') ||
			!this.grant(p, workflowId, 'promote')
		)
			throw denied();
		this.canonicalPromotion.authenticateEvidence(token, binding.evidenceTokenEnv);
	}
	signEvidence(
		p: Principal,
		s: { workspaceId: string; workflowId: string },
		request: ShadowPromotionEvidence,
		result: ShadowMeasuredEvidence,
	) {
		if (!this.canonicalPromotion) throw unavailable();
		return this.canonicalPromotion.signEvidence(p, s, request, result);
	}
	private configuredKey(service: 'capture' | 'sandbox', id: string) {
		const config = this.config[service],
			keys = service === 'capture' ? this.captureKeys : this.sandboxKeys;
		return config.keys.some((k) => k.keyId === id && k.expiresAtMs > Date.now())
			? keys.get(id)
			: undefined;
	}
	private async request(
		service: 'capture' | 'sandbox',
		p: Principal,
		workflowId: string,
		purpose: string,
		request: unknown,
	) {
		const config = this.config[service],
			token = this.secret(config.tokenEnv);
		if (!token || !/^[!-~]{16,8192}$/.test(token)) throw unavailable();
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), 5000),
			requestDigest = hash(request);
		try {
			const response = await this.transport(config.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: {
					Authorization: 'Bearer ' + token,
					'Content-Type': 'application/json',
					Accept: 'application/json',
					'Cache-Control': 'no-store',
				},
				body: canonicalNrj8nJson({ principal: p, workflowId, request }),
				redirect: 'error',
				signal: ctrl.signal,
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const obj = Signed.parse(await readBody(response)),
				b = obj.body,
				key = this.configuredKey(service, b.keyId);
			if (
				!key ||
				b.service !== service ||
				b.workflowId !== workflowId ||
				hash(b.principal) !== hash(p) ||
				b.purpose !== purpose ||
				b.requestDigest !== requestDigest ||
				b.expiresAtMs <= Date.now() ||
				b.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f46-native-v1', b])),
					key,
					Buffer.from(obj.signature, 'hex'),
				)
			)
				throw denied();
			return b.result;
		} catch (e) {
			if (e instanceof ShadowEvalError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async readSnapshot(
		p: Principal,
		workflowId: string,
		candidateRevision: string,
		idempotencyKey?: string,
	): Promise<ShadowSnapshot> {
		if (
			!(await this.authorize(p, workflowId, 'create')) ||
			!Digest.safeParse(candidateRevision).success ||
			!idempotencyKey
		)
			throw denied();
		const request = {
			candidateRevision,
			count: 1000,
			selection: 'latest-production-only',
			redaction: 'opaque-dlp-capture-refs',
			idempotencyKey,
		};
		const snapshot = Snapshot.parse(
			await this.request('capture', p, workflowId, 'shadow/capture-latest', request),
		);
		if (
			snapshot.tenantId !== p.tenantId ||
			snapshot.workflowId !== workflowId ||
			snapshot.candidateRevision !== candidateRevision ||
			snapshot.baselineRevision === candidateRevision ||
			new Set(snapshot.cases.map((c) => c.eventId)).size !== 1000
		)
			throw denied();
		return snapshot;
	}
	private checkContext(p: Principal, c: ShadowContext) {
		if (
			p.tenantId !== c.tenantId ||
			!this.grant(p, c.workflowId, 'replay') ||
			!Digest.safeParse(c.baselineRevision).success ||
			!Digest.safeParse(c.candidateRevision).success
		)
			throw denied();
	}
	private async checkReceipt(
		p: Principal,
		c: ShadowContext,
		receipt: ShadowReceipt,
		signature: string,
	) {
		const key = await this.resolveSigner(p, receipt.signerKeyId);
		if (!key) throw denied();
		verifyShadowReceipt(receipt, c, signature, key);
	}
	async lookup(
		p: Principal,
		c: ShadowContext,
	): Promise<Awaited<ReturnType<ShadowEvalAuthority['lookup']>>> {
		this.checkContext(p, c);
		// A signed 'absent' response is the only condition that permits a new
		// replay. Transport failure, invalid signature or ambiguity is unknown.
		try {
			const result = Lookup.parse(
				await this.request('sandbox', p, c.workflowId, 'shadow/lookup', c),
			);
			if (result.state === 'complete')
				await this.checkReceipt(p, c, result.receipt, result.signature);
			return result;
		} catch {
			return { state: 'unknown' };
		}
	}
	async execute(
		p: Principal,
		c: ShadowContext,
		inputRef: string,
		policy: { mode: 'shadow'; network: 'deny-external-writes'; credentials: 'stub-only' },
	) {
		this.checkContext(p, c);
		if (
			!Ref.safeParse(inputRef).success ||
			policy.mode !== 'shadow' ||
			policy.network !== 'deny-external-writes' ||
			policy.credentials !== 'stub-only'
		)
			throw denied();
		const result = SignedReceipt.parse(
			await this.request('sandbox', p, c.workflowId, 'shadow/execute', {
				context: c,
				inputRef,
				policy,
			}),
		);
		await this.checkReceipt(p, c, result.receipt, result.signature);
		return result;
	}
	async resolveSigner(p: Principal, keyId: string) {
		return await Promise.resolve(
			this.config.bindings.some(
				(b) => b.tenantId === p.tenantId && b.grants.some((g) => g.actorId === p.actorId),
			) && this.config.receiptKeys.some((k) => k.keyId === keyId && k.expiresAtMs > Date.now())
				? (this.receiptKeys.get(keyId) ?? null)
				: null,
		);
	}
	// The standalone feature branch has no canonical F05 deployment service.
	// Never pretend the evaluation is a deployment receipt or change a second
	// revision registry. The integrated F05 adapter must replace this gate.
	promote: ShadowEvalAuthority['promote'] = async () => {
		throw new ShadowEvalError(
			503,
			'SHADOW_CANONICAL_PROMOTION_UNAVAILABLE',
			'Canonical reviewed deployment integration is not configured.',
		);
	};
}
