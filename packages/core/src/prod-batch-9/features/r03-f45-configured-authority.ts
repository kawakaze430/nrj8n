import { createHash, createPrivateKey, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import type { SqlQueryExecutor } from '../../prod-batch-1/db/postgres-repository';
import {
	CodeSandboxError,
	type SandboxAuthority,
	CreateCodeSandboxSchema,
} from './r03-f45-code-sandboxes';
import {
	sandboxDigest,
	validateSandboxProfile,
	type SandboxProfile,
	type SandboxExecutionReceipt,
	type SandboxRuntime,
} from './r03-f45-sandbox-protocol';
import { PureWasmtimeProvider } from './r03-f45-wasmtime-provider';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/);
type Principal = { tenantId: string; actorId: string };
type Access = 'create' | 'read' | 'terminate' | 'worker';
type Scope = { workspaceId: string; workflowRef: string; nodeRef: string; profileRef: string };
const Principal = z.object({ tenantId: Ref, actorId: Ref }).strict();
const Profile = z.custom<SandboxProfile>((value) => {
	try {
		validateSandboxProfile(value as SandboxProfile);
		return true;
	} catch {
		return false;
	}
});
const Pin = z
	.object({ keyId: Digest, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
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
const Config = z
	.object({
		local: z
			.object({ pathEnv: Env, sha256: Digest, privateKeyEnv: Env, keyId: Digest })
			.strict()
			.optional(),
		providers: z
			.array(
				z
					.object({
						runtime: z.enum(['gvisor', 'daytona-microvm']),
						imageDigest: Digest,
						base: Url,
						keys: z.array(Pin).min(1).max(20),
						receiptKeys: z.array(Pin).min(1).max(20),
					})
					.strict(),
			)
			.max(20),
		bindings: z
			.array(
				z
					.object({
						profile: Profile,
						actorIds: z.array(Ref).min(1).max(500),
						workerActorIds: z.array(Ref).min(1).max(100),
						providerTokenEnv: Env.optional(),
						moduleBase64: z.string().max(350000).optional(),
						inputs: z
							.array(
								z
									.object({
										inputRef: Ref,
										inputDigest: Digest,
										scalar: z.number().int().min(-2147483648).max(2147483647).optional(),
									})
									.strict(),
							)
							.min(1)
							.max(500),
					})
					.strict(),
			)
			.min(1)
			.max(200),
	})
	.strict();
const Signed = z
	.object({
		receipt: z.custom<SandboxExecutionReceipt>(
			(r) => typeof r === 'object' && r !== null && !Array.isArray(r),
		),
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const Lookup = z.discriminatedUnion('state', [
	z.object({ state: z.literal('unknown') }).strict(),
	z.object({ state: z.literal('absent') }).strict(),
	Signed.extend({ state: z.literal('found') }).strict(),
]);
const Wire = z
	.object({
		body: z
			.object({
				principal: Principal,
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
type Binding = z.infer<typeof Config>['bindings'][number];
type Provider = z.infer<typeof Config>['providers'][number];
const unavailable = () =>
	new CodeSandboxError(
		503,
		'SANDBOX_PROVIDER_UNAVAILABLE',
		'Pinned isolated sandbox provider unavailable.',
	);
const denied = () =>
	new CodeSandboxError(
		403,
		'SANDBOX_ACCESS_DENIED',
		'Sandbox profile, artifact, input or receipt scope denied.',
	);
const keyId = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ format: 'der', type: 'spki' }))
		.digest('hex');
async function bounded(response: Response): Promise<unknown> {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let size = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			size += item.value.length;
			if (size > 1024 * 1024) {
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
/** Explicit deployment manifest pins source/profile/input constraints; no user
 * path, arbitrary source code, engine options or fallback VM accepted. */
export class ConfiguredSandboxAuthority implements SandboxAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly db: SqlQueryExecutor,
		private readonly secret: (name: string) => string | undefined,
		private readonly nativeAcl: (p: Principal, scope: Scope, action: Access) => Promise<boolean>,
		private readonly workflowId?: string,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 4 * 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const { bindings, providers, local } = this.config;
		const seen = new Set<string>(local ? [local.keyId] : []);
		for (const provider of providers)
			for (const record of [...provider.keys, ...provider.receiptKeys]) {
				if (seen.has(record.keyId) || !record.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const key = createPublicKey(record.pem);
				if (key.asymmetricKeyType !== 'ed25519' || keyId(key) !== record.keyId) throw unavailable();
				seen.add(record.keyId);
				this.keys.set(record.keyId, key);
			}
		if (
			new Set(providers.map((p) => sandboxDigest([p.runtime, p.imageDigest]))).size !==
				providers.length ||
			new Set(
				bindings.map((b) =>
					sandboxDigest([
						b.profile.tenantId,
						b.profile.workspaceId,
						b.profile.workflowRef,
						b.profile.nodeRef,
						b.profile.profileRef,
					]),
				),
			).size !== bindings.length
		)
			throw unavailable();
		this.validateBindings(bindings, providers, local);
	}
	private validateBindings(
		bindings: Binding[],
		providers: Provider[],
		local: z.infer<typeof Config>['local'],
	) {
		for (const b of bindings) {
			const p = b.profile;
			if (
				p.tenantId !== p.workspaceId ||
				new Set(b.inputs.map((i) => i.inputRef)).size !== b.inputs.length
			)
				throw unavailable();
			if (p.runtime === 'wasmtime') {
				if (
					!local ||
					p.runtimeImageDigest !== local.sha256 ||
					!b.moduleBase64 ||
					b.providerTokenEnv
				)
					throw unavailable();
				const module = Buffer.from(b.moduleBase64, 'base64');
				if (
					module.toString('base64') !== b.moduleBase64 ||
					createHash('sha256').update(module).digest('hex') !== p.artifactDigest ||
					b.inputs.some((i) => i.scalar === undefined || sandboxDigest(i.scalar) !== i.inputDigest)
				)
					throw unavailable();
			} else if (
				!b.providerTokenEnv ||
				b.moduleBase64 !== undefined ||
				b.inputs.some((i) => i.scalar !== undefined) ||
				!providers.some((r) => r.runtime === p.runtime && r.imageDigest === p.runtimeImageDigest)
			)
				throw unavailable();
		}
	}
	private binding(p: Principal, s: Scope) {
		if (this.workflowId !== undefined && s.workflowRef !== this.workflowId) return undefined;
		return this.config.bindings.find(
			(b) =>
				b.profile.tenantId === p.tenantId &&
				b.profile.workspaceId === s.workspaceId &&
				b.profile.workflowRef === s.workflowRef &&
				b.profile.nodeRef === s.nodeRef &&
				b.profile.profileRef === s.profileRef,
		);
	}
	private exact(p: Principal, s: SandboxProfile) {
		const b = this.binding(p, s);
		return b && sandboxDigest(b.profile) === sandboxDigest(s) ? b : undefined;
	}
	async authorize(p: Principal, s: Scope, action: 'create' | 'read' | 'terminate') {
		return (
			this.binding(p, s)?.actorIds.includes(p.actorId) === true &&
			(await this.nativeAcl(p, s, action))
		);
	}
	async resolveProfile(p: Principal, input: z.infer<typeof CreateCodeSandboxSchema>) {
		return (await this.authorize(p, input, 'create'))
			? (this.binding(p, input)?.profile ?? null)
			: null;
	}
	async authorizeExecution(p: Principal, s: SandboxProfile, inputRef: string, inputDigest: string) {
		const b = this.exact(p, s);
		return (
			!!b &&
			b.actorIds.includes(p.actorId) &&
			b.inputs.some((i) => i.inputRef === inputRef && i.inputDigest === inputDigest) &&
			(await this.nativeAcl(p, s, 'create'))
		);
	}
	async authorizeWorker(p: Principal, s?: SandboxProfile) {
		const bindings = s
			? [this.exact(p, s)].filter((b): b is Binding => !!b)
			: this.config.bindings.filter((b) => b.profile.tenantId === p.tenantId);
		if (!bindings.length) return false;
		for (const b of bindings)
			if (!b.workerActorIds.includes(p.actorId) || !(await this.nativeAcl(p, b.profile, 'worker')))
				return false;
		return true;
	}
	private local(b: Binding) {
		const cfg = this.config.local;
		if (!cfg || !b.moduleBase64) throw unavailable();
		const path = this.secret(cfg.pathEnv),
			pem = this.secret(cfg.privateKeyEnv);
		if (!path || !pem) throw unavailable();
		const key = createPrivateKey(pem),
			publicKey = createPublicKey(key);
		if (key.asymmetricKeyType !== 'ed25519' || keyId(publicKey) !== cfg.keyId) throw unavailable();
		const module = Buffer.from(b.moduleBase64, 'base64');
		return new PureWasmtimeProvider(
			this.db,
			{ path, sha256: cfg.sha256 },
			{
				readModule: async (profile) => {
					if (sandboxDigest(profile) !== sandboxDigest(b.profile)) throw denied();
					return await Promise.resolve(module);
				},
				readScalar: async (profile, inputRef) => {
					const entry = b.inputs.find((i) => i.inputRef === inputRef);
					if (sandboxDigest(profile) !== sandboxDigest(b.profile) || entry?.scalar === undefined)
						throw denied();
					return await Promise.resolve(entry.scalar);
				},
			},
			key,
			cfg.keyId,
		);
	}
	private remoteProvider(s: SandboxProfile) {
		const provider = this.config.providers.find(
			(r) => r.runtime === s.runtime && r.imageDigest === s.runtimeImageDigest,
		);
		if (!provider) throw unavailable();
		return provider;
	}
	private async remote(
		p: Principal,
		b: Binding,
		provider: Provider,
		purpose: string,
		request: unknown,
		signal: AbortSignal,
	): Promise<unknown> {
		const token = b.providerTokenEnv ? this.secret(b.providerTokenEnv) : undefined;
		if (!token || !/^[!-~]{32,8192}$/.test(token) || signal.aborted) throw unavailable();
		try {
			const response = await this.transport(provider.base.replace(/\/$/, '') + '/' + purpose, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
				redirect: 'error',
				signal,
				body: JSON.stringify({ principal: p, request }),
			});
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const wire = Wire.parse(await bounded(response)),
				body = wire.body,
				key = provider.keys.some((k) => k.keyId === body.keyId && k.expiresAtMs > Date.now())
					? this.keys.get(body.keyId)
					: undefined;
			if (
				!key ||
				sandboxDigest(body.principal) !== sandboxDigest(p) ||
				body.purpose !== purpose ||
				body.requestDigest !== sandboxDigest(request) ||
				body.expiresAtMs <= Date.now() ||
				body.expiresAtMs > Date.now() + 300000 ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f45-runtime-v1', body])),
					key,
					Buffer.from(wire.signature, 'hex'),
				)
			)
				throw denied();
			return body.result;
		} catch (e) {
			if (e instanceof CodeSandboxError) throw e;
			throw unavailable();
		}
	}
	async lookup(p: Principal, s: SandboxProfile, operationId: string, signal: AbortSignal) {
		const b = this.exact(p, s);
		if (!b || !(await this.authorizeWorker(p, s))) throw denied();
		if (s.runtime === 'wasmtime') return await this.local(b).lookup(s, operationId);
		return Lookup.parse(
			await this.remote(
				p,
				b,
				this.remoteProvider(s),
				'operation/lookup',
				{ profile: s, operationId },
				signal,
			),
		);
	}
	async canExecuteIdempotently(
		p: Principal,
		s: SandboxProfile,
		operationId: string,
		signal: AbortSignal,
	) {
		const b = this.exact(p, s);
		if (!b || !(await this.authorizeWorker(p, s))) return false;
		if (s.runtime === 'wasmtime') {
			this.local(b);
			return true;
		}
		const decision = z
			.object({ idempotent: z.boolean() })
			.strict()
			.parse(
				await this.remote(
					p,
					b,
					this.remoteProvider(s),
					'operation/idempotency',
					{ profile: s, operationId },
					signal,
				),
			);
		return decision.idempotent;
	}
	async execute(
		p: Principal,
		s: SandboxProfile,
		operationId: string,
		inputRef: string,
		inputDigest: string,
		signal: AbortSignal,
	) {
		const b = this.exact(p, s);
		if (
			!b ||
			!(await this.authorizeWorker(p, s)) ||
			!b.inputs.some((i) => i.inputRef === inputRef && i.inputDigest === inputDigest)
		)
			throw denied();
		if (s.runtime === 'wasmtime')
			return await this.local(b).execute(s, operationId, inputRef, inputDigest, signal);
		return Signed.parse(
			await this.remote(
				p,
				b,
				this.remoteProvider(s),
				'operation/execute',
				{ profile: s, operationId, inputRef, inputDigest },
				signal,
			),
		);
	}
	async resolveSigner(
		p: Principal,
		runtime: SandboxRuntime,
		imageDigest: string,
		id: string,
		_signal: AbortSignal,
	) {
		const hasScope = this.config.bindings.some(
			(b) =>
				b.profile.tenantId === p.tenantId &&
				b.profile.runtime === runtime &&
				b.profile.runtimeImageDigest === imageDigest &&
				b.workerActorIds.includes(p.actorId),
		);
		if (!hasScope) return null;
		if (runtime === 'wasmtime') {
			const cfg = this.config.local;
			if (!cfg || cfg.sha256 !== imageDigest || cfg.keyId !== id) return null;
			const pem = this.secret(cfg.privateKeyEnv);
			if (!pem) return null;
			const key = createPublicKey(createPrivateKey(pem));
			return key.asymmetricKeyType === 'ed25519' && keyId(key) === id ? key : null;
		}
		const provider = this.config.providers.find(
			(r) => r.runtime === runtime && r.imageDigest === imageDigest,
		);
		return provider?.receiptKeys.some((k) => k.keyId === id && k.expiresAtMs > Date.now())
			? (this.keys.get(id) ?? null)
			: null;
	}
}
