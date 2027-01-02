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
import { canonicalNrj8nJson, type Nrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	CapabilityCredentialError,
	ConsumeCapabilityGrantSchema,
	type CapabilityAuthority,
	type CapabilityCredentialService,
} from './r03-f43-capability-credentials';
import {
	allowedCapabilityAction,
	capabilityHash,
	parseStepCapabilityToken,
	type CapabilityClaims,
	type CapabilityContext,
} from './r03-f43-capability-token';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/);
const Action = z.string().refine(allowedCapabilityAction);
export const CapabilityPrincipalSchema = z.object({ tenantId: Ref, actorId: Ref }).strict();
const Step = z
	.object({ stepId: Ref, nodeId: Ref, credentialRef: Ref, action: Action, inputDigest: Digest })
	.strict();
const Context = Step.extend({
	tenantId: Ref,
	actorId: Ref,
	workflowId: Ref,
	executionId: Ref,
}).strict();
const Entitlement = Context.extend({
	vaultKeyId: Ref,
	policyRevision: Ref,
	allowed: z.boolean(),
}).strict();
const Url = z
	.string()
	.max(1024)
	.refine((value) => {
		try {
			const u = new URL(value);
			return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
		} catch {
			return false;
		}
	});
const Pin = z
	.object({ keyId: Digest, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Transport = z.object({ base: Url, keys: z.array(Pin).min(1).max(20) }).strict();
const Binding = z
	.object({
		tenantId: Ref,
		workflowId: Ref,
		executionId: Ref,
		actorId: Ref,
		workerTokenEnv: Env,
		policyTokenEnv: Env,
		vaultTokenEnv: Env,
		steps: z.array(Step).min(1).max(250),
	})
	.strict();
const Config = z
	.object({
		policy: Transport,
		vault: Transport,
		tenants: z
			.array(
				z
					.object({
						tenantId: Ref,
						activeKeyId: Digest,
						signers: z
							.array(
								z
									.object({
										keyId: Digest,
										privateKeyEnv: Env,
										expiresAtMs: z.number().int().positive(),
									})
									.strict(),
							)
							.min(1)
							.max(20),
					})
					.strict(),
			)
			.min(1)
			.max(200),
		bindings: z.array(Binding).min(1).max(1000),
	})
	.strict();
const Wire = z
	.object({
		body: z
			.object({
				principal: CapabilityPrincipalSchema,
				purpose: Ref,
				requestDigest: Digest,
				keyId: Digest,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const BrokerDecision = z.object({ allowed: z.boolean(), idempotent: z.boolean() }).strict();
const Json = z.custom<Nrj8nJson>((value) => {
	try {
		return Buffer.byteLength(canonicalNrj8nJson(value), 'utf8') <= 65536;
	} catch {
		return false;
	}
});
const Receipt = z
	.object({
		permitId: Digest,
		operationId: Digest,
		inputDigest: Digest,
		outputDigest: Digest,
		status: z.literal('completed'),
		output: Json,
	})
	.strict();
type Principal = z.infer<typeof CapabilityPrincipalSchema>;
type Binding = z.infer<typeof Binding>;
type Phase = 'issue' | 'consume' | 'read' | 'revoke';
type Entitlement = z.infer<typeof Entitlement>;
const denied = () =>
	new CapabilityCredentialError(
		403,
		'CAPABILITY_ENTITLEMENT_DENIED',
		'Scoped R22 policy or credential broker denied this node action.',
	);
const unavailable = () =>
	new CapabilityCredentialError(
		503,
		'CAPABILITY_AUTHORITY_UNAVAILABLE',
		'Scoped capability authority or broker unavailable.',
	);
const publicId = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex');
const hashed = (value: string) => createHash('sha256').update(value, 'utf8').digest();
export const capabilityOperationId = (c: CapabilityContext) =>
	capabilityHash([
		'f41-step',
		capabilityHash(['f41-run', c.tenantId, c.workflowId, c.executionId]),
		c.stepId,
	]);
async function bounded(response: Response): Promise<unknown> {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let total = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			total += item.value.length;
			if (total > 1024 * 1024) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(item.value);
		}
		return JSON.parse(
			new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
		) as unknown;
	} finally {
		reader.releaseLock();
	}
}
/** F43 owns the narrow authorization boundary. Independently pinned R22 and
 * R08/F07 services, native ACL and immutable step bindings must all agree. */
export class ConfiguredCapabilityAuthority implements CapabilityAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly pins = {
		policy: new Map<string, KeyObject>(),
		vault: new Map<string, KeyObject>(),
	};
	constructor(
		raw: string,
		private readonly secret: (name: string) => string | undefined,
		private readonly nativeAcl: (
			p: Principal,
			c: CapabilityContext,
			phase: Phase,
		) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 2 * 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const seen = new Set<string>();
		for (const service of ['policy', 'vault'] as const)
			for (const pin of this.config[service].keys) {
				if (seen.has(pin.keyId) || !pin.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const key = createPublicKey(pin.pem);
				if (key.asymmetricKeyType !== 'ed25519' || publicId(key) !== pin.keyId) throw unavailable();
				seen.add(pin.keyId);
				this.pins[service].set(pin.keyId, key);
			}
		const { tenants, bindings } = this.config;
		for (const tenant of tenants)
			for (const key of tenant.signers) {
				if (seen.has(key.keyId)) throw unavailable();
				seen.add(key.keyId);
			}
		if (
			new Set(tenants.map((t) => t.tenantId)).size !== tenants.length ||
			tenants.some((t) => !t.signers.some((k) => k.keyId === t.activeKeyId)) ||
			new Set(
				bindings.map((b) => capabilityHash([b.tenantId, b.workflowId, b.executionId, b.actorId])),
			).size !== bindings.length ||
			bindings.some(
				(b) =>
					!tenants.some((t) => t.tenantId === b.tenantId) ||
					new Set([b.workerTokenEnv, b.policyTokenEnv, b.vaultTokenEnv]).size !== 3 ||
					new Set(b.steps.map((s) => s.stepId)).size !== b.steps.length,
			)
		)
			throw unavailable();
	}
	private binding(p: Principal, c: CapabilityContext): Binding | undefined {
		if (c.tenantId !== p.tenantId || c.actorId !== p.actorId) return undefined;
		const b = this.config.bindings.find(
			(b) =>
				b.tenantId === p.tenantId &&
				b.actorId === p.actorId &&
				b.workflowId === c.workflowId &&
				b.executionId === c.executionId,
		);
		return b?.steps.some(
			(s) =>
				s.stepId === c.stepId &&
				s.nodeId === c.nodeId &&
				s.credentialRef === c.credentialRef &&
				s.action === c.action &&
				s.inputDigest === c.inputDigest,
		)
			? b
			: undefined;
	}
	authenticateWorker(p: Principal, c: CapabilityContext, token: string) {
		const b = this.binding(p, c),
			secret = b ? this.secret(b.workerTokenEnv) : undefined;
		if (
			!secret ||
			!/^[!-~]{32,8192}$/.test(secret) ||
			!/^[!-~]{32,8192}$/.test(token) ||
			!timingSafeEqual(hashed(secret), hashed(token))
		)
			throw denied();
	}
	private async request(
		service: 'policy' | 'vault',
		p: Principal,
		b: Binding,
		purpose: string,
		request: unknown,
	): Promise<unknown> {
		const config = this.config[service],
			token = this.secret(service === 'policy' ? b.policyTokenEnv : b.vaultTokenEnv);
		if (!token || !/^[!-~]{32,8192}$/.test(token)) throw unavailable();
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), purpose === 'action/execute' ? 15000 : 5000);
		try {
			const response = await this.transport(config.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
				redirect: 'error',
				signal: ctrl.signal,
				body: JSON.stringify({ principal: p, request }),
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const wire = Wire.parse(await bounded(response)),
				body = wire.body,
				key = config.keys.some((k) => k.keyId === body.keyId && k.expiresAtMs > Date.now())
					? this.pins[service].get(body.keyId)
					: undefined;
			if (
				!key ||
				capabilityHash(body.principal) !== capabilityHash(p) ||
				body.purpose !== purpose ||
				body.requestDigest !== capabilityHash(request) ||
				body.expiresAtMs <= Date.now() ||
				body.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(
						canonicalNrj8nJson([
							service === 'policy' ? 'nrj8n-r22-capability-v1' : 'nrj8n-r08-broker-v1',
							body,
						]),
					),
					key,
					Buffer.from(wire.signature, 'hex'),
				)
			)
				throw denied();
			return body.result;
		} catch (error) {
			if (error instanceof CapabilityCredentialError) throw error;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async resolveEntitlement(p: Principal, c: CapabilityContext, phase: 'issue' | 'consume') {
		const b = this.binding(p, c);
		if (!b || !(await this.nativeAcl(p, c, phase))) return null;
		const result = Entitlement.safeParse(
			await this.request('policy', p, b, 'entitlement/check', {
				context: c,
				phase,
				operationId: capabilityOperationId(c),
			}),
		);
		return result.success ? result.data : null;
	}
	async verifyBroker(p: Principal, e: Entitlement) {
		const b = this.binding(p, e);
		if (!b || !e.allowed) return false;
		const result = BrokerDecision.safeParse(
			await this.request('vault', p, b, 'capability/check', {
				entitlement: e,
				operationId: capabilityOperationId(e),
			}),
		);
		return result.success && result.data.allowed && result.data.idempotent;
	}
	async authorizeGrant(p: Principal, c: CapabilityClaims, action: 'read' | 'revoke') {
		return !!this.binding(p, c) && (await this.nativeAcl(p, c, action));
	}
	async activeSigner(p: Principal) {
		const key = this.config.tenants.find((t) => t.tenantId === p.tenantId)?.activeKeyId;
		return key ? await this.resolveSigningKey(p, key) : null;
	}
	async resolveSigningKey(p: Principal, id: string) {
		const pin = this.config.tenants
			.find((t) => t.tenantId === p.tenantId)
			?.signers.find((k) => k.keyId === id && k.expiresAtMs > Date.now());
		const pem = pin ? this.secret(pin.privateKeyEnv) : undefined;
		if (!pem) return null;
		const privateKey = createPrivateKey(pem),
			publicKey = createPublicKey(privateKey);
		if (privateKey.asymmetricKeyType !== 'ed25519' || publicId(publicKey) !== id)
			throw unavailable();
		return { keyId: id, privateKey, publicKey };
	}
	async resolvePublicKey(p: Principal, id: string) {
		return (await this.resolveSigningKey(p, id))?.publicKey ?? null;
	}
	/** Called only after atomic one-time consume. The vault receives a signed
	 * permit, not arbitrary credentials or an unsigned caller scope. */
	async execute(
		p: Principal,
		service: CapabilityCredentialService,
		key: string,
		input: z.input<typeof ConsumeCapabilityGrantSchema>,
		raw: unknown,
	) {
		const grant = ConsumeCapabilityGrantSchema.parse(input),
			token = grant.token;
		const payload = Json.safeParse(raw);
		if (!payload.success) throw denied();
		let claims: CapabilityClaims;
		try {
			claims = parseStepCapabilityToken(token).claims;
		} catch {
			throw denied();
		}
		const c = Context.parse(
				Object.fromEntries(
					Object.keys(Context.shape).map((key) => [key, claims[key as keyof CapabilityClaims]]),
				),
			),
			b = this.binding(p, c);
		if (
			!b ||
			!(await this.nativeAcl(p, c, 'consume')) ||
			capabilityHash(payload.data) !== c.inputDigest ||
			capabilityHash(payload.data) !== grant.inputDigest
		)
			throw denied();
		const permit = await service.consume(p, key, grant);
		if (
			permit.inputDigest !== c.inputDigest ||
			permit.stepId !== c.stepId ||
			permit.action !== c.action ||
			permit.expiresAtMs !== claims.expiresAtMs ||
			permit.expiresAtMs <= Date.now() ||
			permit.permitId !== capabilityHash(['f43-permit', claims.jti, c.inputDigest])
		)
			throw denied();
		const signer = await this.resolveSigningKey(p, claims.signerKeyId);
		if (!signer) throw unavailable();
		const body = {
			context: c,
			grantId: claims.jti,
			permitId: permit.permitId,
			operationId: capabilityOperationId(c),
			vaultKeyId: claims.vaultKeyId,
			policyRevision: claims.policyRevision,
			expiresAtMs: permit.expiresAtMs,
			keyId: signer.keyId,
		};
		const signed = {
			body,
			signature: sign(
				null,
				Buffer.from(canonicalNrj8nJson(['nrj8n-f43-action-permit-v1', body])),
				signer.privateKey,
			).toString('hex'),
		};
		const result = Receipt.safeParse(
			await this.request('vault', p, b, 'action/execute', { permit: signed, input: payload.data }),
		);
		if (
			!result.success ||
			result.data.permitId !== permit.permitId ||
			result.data.operationId !== body.operationId ||
			result.data.inputDigest !== c.inputDigest ||
			capabilityHash(result.data.output) !== result.data.outputDigest
		)
			throw denied();
		return result.data;
	}
	/** F41 crash recovery: read an existing provider receipt, never redispatch.
	 * Absence/ambiguity is deliberately projected as unknown, not execution permission. */
	async lookup(p: Principal, c: CapabilityContext) {
		const b = this.binding(p, c);
		if (!b || !(await this.nativeAcl(p, c, 'consume'))) throw denied();
		const e = await this.resolveEntitlement(p, c, 'consume');
		if (
			!e ||
			!e.allowed ||
			Object.entries(c).some(([key, value]) => e[key as keyof CapabilityContext] !== value) ||
			!(await this.verifyBroker(p, e))
		)
			throw denied();
		const operationId = capabilityOperationId(c),
			result = z
				.discriminatedUnion('state', [
					z.object({ state: z.literal('found'), receipt: Receipt }).strict(),
					z.object({ state: z.literal('absent') }).strict(),
					z.object({ state: z.literal('unknown') }).strict(),
				])
				.safeParse(
					await this.request('vault', p, b, 'action/lookup', {
						context: c,
						operationId,
						policyRevision: e.policyRevision,
						vaultKeyId: e.vaultKeyId,
					}),
				);
		if (!result.success) throw denied();
		if (result.data.state !== 'found') return { state: 'unknown' as const };
		const receipt = result.data.receipt;
		if (
			receipt.operationId !== operationId ||
			receipt.inputDigest !== c.inputDigest ||
			capabilityHash(receipt.output) !== receipt.outputDigest
		)
			throw denied();
		return { state: 'found' as const, receipt };
	}
}
