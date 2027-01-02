import { createPublicKey, verify, timingSafeEqual, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	BrowserScopeSchema,
	SignedR15EventSchema,
	r15Digest,
	type BrowserScope,
	type R15Artifact,
} from './r03-f60-r15-protocol';
import {
	BrowserActuationError,
	type BrowserActuationAuthority,
	type BrowserProfile,
	type BrowserIntent,
	type R15Provider,
	type NativeWaitReceipt,
	type R15NativeReceipt,
} from './r03-f60-browser-actuation';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/);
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
	.object({ keyId: Ref, pem: z.string().max(512), expiresAtMs: z.number().int().positive() })
	.strict();
const Profile = z
	.object({
		profileRef: Ref,
		portalOrigin: Url,
		pathPrefix: z.string().min(1).max(512),
		nativeResumeOrigin: Url,
		nativeResumePathPrefix: z.string().min(1).max(512),
		mode: z.enum(['read-only', 'human-approved']),
		policyRef: Ref,
		signingKeyId: Ref,
		approvalKeyId: Ref,
	})
	.strict();
const Binding = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		workflowId: Ref,
		nodeId: Ref,
		profile: Profile,
		creatorActorIds: z.array(Ref).min(1).max(100),
		readerActorIds: z.array(Ref).max(100),
		observerActorIds: z.array(Ref).max(100),
		workerActorIds: z.array(Ref).max(100),
		r15Base: Url,
		r15TokenEnv: Env,
		nodeActorId: Ref,
		nodeTokenEnv: Env,
		observerActorId: Ref,
		observerTokenEnv: Env,
	})
	.strict();
const Config = z
	.object({
		nativeBase: Url,
		nativeTokenEnv: Env,
		encryptionKeyEnv: Env,
		eventKeys: z.array(Key).min(1).max(20),
		approvalKeys: z.array(Key).min(1).max(20),
		nativeKeys: z.array(Key).min(1).max(20),
		bindings: z.array(Binding).max(200),
	})
	.strict();
const NativeResponse = z
	.object({
		body: z
			.object({
				scope: BrowserScopeSchema,
				purpose: Ref,
				requestDigest: Digest,
				result: z.unknown(),
				keyId: Ref,
				expiresAtMs: z.number().int().positive(),
			})
			.strict(),
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const Wait = z
	.object({ resumeRef: Ref, inputDigest: Digest, status: z.literal('registered') })
	.strict();
const Receipt = z
	.object({
		operationId: Digest,
		providerTaskId: Ref,
		sequence: z.number().int().positive(),
		checkpointDigest: Digest,
		eventDigest: Digest,
		inputDigest: Digest,
		status: z.enum(['paused', 'continued', 'failed']),
	})
	.strict();
const unavailable = () =>
		new BrowserActuationError(
			503,
			'BROWSER_NATIVE_UNAVAILABLE',
			'Native R15 or wait transport unavailable.',
		),
	denied = () =>
		new BrowserActuationError(403, 'BROWSER_SCOPE_DENIED', 'Native R15 authority denied scope.');
const pathRef = (id: string) =>
	encodeURIComponent(
		z
			.string()
			.regex(/^[A-Za-z0-9_-]{1,160}$/)
			.parse(id),
	);
async function readBytes(response: Response, maximum: number) {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		parts: Uint8Array[] = [];
	let total = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			total += item.value.length;
			if (total > maximum) {
				await reader.cancel();
				throw unavailable();
			}
			parts.push(item.value);
		}
	} finally {
		reader.releaseLock();
	}
	return Buffer.concat(parts);
}
async function readJson(response: Response) {
	return JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(await readBytes(response, 1024 * 1024)),
	) as unknown;
}
/** Actual R15 REST transport: only deployment-pinned service endpoint, never
 * direct requests to a caller-controlled portal, screenshot URL or redirect. */
export class R15HttpProvider implements R15Provider {
	constructor(
		private readonly base: string,
		private readonly secret: () => string | undefined,
		private readonly transport: typeof fetch = fetch,
	) {
		Url.parse(base);
	}
	private async request(
		method: 'GET' | 'POST',
		path: string,
		body?: unknown,
		missing = false,
		artifact?: R15Artifact,
	) {
		const token = this.secret();
		if (
			!token ||
			token.length > 8192 ||
			Array.from(token).some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)
		)
			throw unavailable();
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), 15000);
		try {
			const response = await this.transport(this.base.replace(/\/$/, '') + '/r15/v1/' + path, {
				method,
				headers: {
					'Cache-Control': 'no-store',
					Authorization: 'Bearer ' + token,
					Accept: artifact ? artifact.mime : 'application/json',
					...(body ? { 'Content-Type': 'application/json' } : {}),
				},
				body: body === undefined ? undefined : canonicalNrj8nJson(body),
				redirect: 'error',
				signal: ctrl.signal,
			});
			if (response.status === 404 && missing) {
				await response.body?.cancel();
				return null;
			}
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			if (artifact) {
				if (response.headers.get('content-type')?.split(';')[0] !== artifact.mime)
					throw unavailable();
				return await readBytes(response, artifact.size);
			}
			return await readJson(response);
		} catch (e) {
			if (e instanceof BrowserActuationError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async lookup(operationId: string) {
		const result = await this.request(
			'GET',
			'tasks/by-operation/' + Digest.parse(operationId),
			undefined,
			true,
		);
		return result === null ? null : SignedR15EventSchema.parse(result);
	}
	async start(intent: BrowserIntent) {
		return SignedR15EventSchema.parse(await this.request('POST', 'actuate', intent));
	}
	async artifact(taskId: string, ref: R15Artifact) {
		const result = await this.request(
			'GET',
			'tasks/' + pathRef(taskId) + '/artifacts/' + pathRef(ref.id),
			undefined,
			false,
			ref,
		);
		if (!Buffer.isBuffer(result)) throw unavailable();
		return result;
	}
}
type P = { tenantId: string; actorId: string };

/** The outbox is claimed by tenant, not node. Only a worker authorized on
 * every configured node may take a tenant lease. No guessed worker. */
export function selectR15TenantWorkers(bindings: ReadonlyArray<{
	tenantId: string; workspaceId: string; workerActorIds: readonly string[];
}>) {
	const groups = new Map<string, Set<string>>();
	for (const binding of bindings) {
		const actors = new Set(binding.tenantId === binding.workspaceId ? binding.workerActorIds : []);
		const prior = groups.get(binding.tenantId);
		groups.set(binding.tenantId, prior ? new Set([...prior].filter(actor => actors.has(actor))) : actors);
	}
	const workers: P[] = [], heldTenants: string[] = [];
	for (const [tenantId, actors] of groups) {
		const actorId = [...actors].sort()[0];
		if (actorId) workers.push({ tenantId, actorId });
		else heldTenants.push(tenantId);
	}
	return { workers, heldTenants };
}

export class ConfiguredBrowserActuationAuthority implements BrowserActuationAuthority {
	readonly encryptionKey: Buffer;
	private readonly config: z.infer<typeof Config>;
	private readonly eventMap = new Map<string, KeyObject>();
	private readonly approvals = new Map<string, KeyObject>();
	private readonly nativeMap = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly readSecret: (name: string) => string | undefined,
		private readonly nativeAuthorize: (
			p: P,
			s: BrowserScope,
			action: 'create' | 'read' | 'observe' | 'worker',
		) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 512 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		const secret = readSecret(this.config.encryptionKeyEnv);
		if (!secret || !/^[a-f0-9]{64}$/.test(secret)) throw unavailable();
		this.encryptionKey = Buffer.from(secret, 'hex');
		for (const [keys, map] of [
			[this.config.eventKeys, this.eventMap],
			[this.config.approvalKeys, this.approvals],
			[this.config.nativeKeys, this.nativeMap],
		] as const) {
			for (const k of keys) {
				if (map.has(k.keyId) || !k.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const p = createPublicKey(k.pem);
				if (p.type !== 'public' || p.asymmetricKeyType !== 'ed25519') throw unavailable();
				map.set(k.keyId, p);
			}
		}
		const ids = this.config.bindings.map((b) =>
			r15Digest([b.tenantId, b.workspaceId, b.workflowId, b.nodeId]),
		);
		if (new Set(ids).size !== ids.length) throw unavailable();
		for (const b of this.config.bindings) {
			const event = this.eventMap.get(b.profile.signingKeyId),
				approval = this.approvals.get(b.profile.approvalKeyId);
			if (
				!event ||
				!approval ||
				event
					.export({ type: 'spki', format: 'der' })
					.equals(approval.export({ type: 'spki', format: 'der' }))
			)
				throw unavailable();
		}
	}
	configuredWorkers() {
		return selectR15TenantWorkers(this.config.bindings);
	}

	private binding(scope: BrowserScope, ref?: string) {
		return this.config.bindings.find(
			(b) =>
				b.tenantId === scope.tenantId &&
				b.workspaceId === scope.workspaceId &&
				b.workflowId === scope.workflowId &&
				b.nodeId === scope.nodeId &&
				(ref === undefined || b.profile.profileRef === ref),
		);
	}
	private exact(scope: BrowserScope, profile: BrowserProfile) {
		const b = this.binding(scope, profile.profileRef);
		return b && r15Digest(b.profile) === r15Digest(profile) ? b : undefined;
	}
	async authorize(p: P, s: BrowserScope, action: 'create' | 'read' | 'observe' | 'worker') {
		const match = this.config.bindings.filter(
				(b) =>
					b.tenantId === s.tenantId &&
					b.workspaceId === s.workspaceId &&
					b.workflowId === s.workflowId &&
					b.nodeId === s.nodeId,
			),
			allowed = match.some((b) =>
				(action === 'create'
					? b.creatorActorIds
					: action === 'read'
						? b.readerActorIds
						: action === 'observe'
							? b.observerActorIds
							: b.workerActorIds
				).includes(p.actorId),
			);
		if (p.tenantId !== s.tenantId || !allowed || !(await this.nativeAuthorize(p, s, action)))
			return false;
		const raw = await this.native(s, 'authorize', { principal: p, action });
		return z
			.object({ allowed: z.literal(true) })
			.strict()
			.safeParse(raw).success;
	}
	async resolveProfile(scope: BrowserScope, ref: string) {
		const b = this.binding(scope, ref);
		return b && b.creatorActorIds.includes(scope.actorId) ? b.profile : null;
	}
	async provider(scope: BrowserScope, profile: BrowserProfile) {
		const b = this.exact(scope, profile);
		return b
			? new R15HttpProvider(b.r15Base, () => this.readSecret(b.r15TokenEnv), this.transport)
			: null;
	}
	async eventKey(scope: BrowserScope, profile: BrowserProfile, keyId: string) {
		return this.exact(scope, profile) &&
			profile.signingKeyId === keyId &&
			this.config.eventKeys.some((k) => k.keyId === keyId && k.expiresAtMs > Date.now())
			? (this.eventMap.get(keyId) ?? null)
			: null;
	}
	async approvalKey(scope: BrowserScope, profile: BrowserProfile, keyId: string) {
		return this.exact(scope, profile) &&
			profile.approvalKeyId === keyId &&
			this.config.approvalKeys.some((k) => k.keyId === keyId && k.expiresAtMs > Date.now())
			? (this.approvals.get(keyId) ?? null)
			: null;
	}
	authenticateNode(tenantId: string, workflowId: string, nodeId: string, token: string) {
		const matches = this.config.bindings.filter(
			(b) =>
				b.tenantId === tenantId &&
				b.workspaceId === tenantId &&
				b.workflowId === workflowId &&
				b.nodeId === nodeId &&
				b.creatorActorIds.includes(b.nodeActorId),
		);
		const accepted = matches.filter((b) => {
			const secret = this.readSecret(b.nodeTokenEnv);
			return (
				!!secret &&
				secret.length >= 32 &&
				token.length <= 8192 &&
				timingSafeEqual(Buffer.from(r15Digest(secret), 'hex'), Buffer.from(r15Digest(token), 'hex'))
			);
		});
		if (accepted.length !== 1) throw denied();
		return accepted[0].nodeActorId;
	}
	authenticateObservation(scope: BrowserScope, token: string) {
		const matches = this.config.bindings.filter(
			(b) =>
				b.tenantId === scope.tenantId &&
				b.workspaceId === scope.workspaceId &&
				b.workflowId === scope.workflowId &&
				b.nodeId === scope.nodeId &&
				b.observerActorIds.includes(b.observerActorId),
		);
		const accepted = matches.filter((b) => {
			const secret = this.readSecret(b.observerTokenEnv);
			return (
				!!secret &&
				secret.length >= 32 &&
				token.length <= 8192 &&
				timingSafeEqual(Buffer.from(r15Digest(secret), 'hex'), Buffer.from(r15Digest(token), 'hex'))
			);
		});
		if (accepted.length !== 1) throw denied();
		return accepted[0].observerActorId;
	}
	private async native(scope: BrowserScope, purpose: string, request: unknown) {
		if (!this.binding(scope)) throw denied();
		const token = this.readSecret(this.config.nativeTokenEnv);
		if (
			!token ||
			token.length > 8192 ||
			Array.from(token).some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)
		)
			throw unavailable();
		const ctrl = new AbortController(),
			timer = setTimeout(() => ctrl.abort(), 20000);
		try {
			const response = await this.transport(
				this.config.nativeBase.replace(/\/$/, '') + '/' + purpose,
				{
					method: 'POST',
					headers: {
						'Cache-Control': 'no-store',
						Authorization: 'Bearer ' + token,
						'Content-Type': 'application/json',
						Accept: 'application/json',
					},
					body: canonicalNrj8nJson({ scope, request }),
					redirect: 'error',
					signal: ctrl.signal,
				},
			);
			if (response.status === 403) throw denied();
			if (!response.ok) throw unavailable();
			const r = NativeResponse.parse(await readJson(response)),
				b = r.body,
				key = this.nativeMap.get(b.keyId);
			if (
				!key ||
				!this.config.nativeKeys.some((k) => k.keyId === b.keyId && k.expiresAtMs > Date.now()) ||
				b.expiresAtMs <= Date.now() ||
				b.expiresAtMs > Date.now() + 300000 ||
				r15Digest(b.scope) !== r15Digest(scope) ||
				b.purpose !== purpose ||
				b.requestDigest !== r15Digest(request) ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-r15-native-v1', b])),
					key,
					Buffer.from(r.signature, 'hex'),
				)
			)
				throw denied();
			return b.result;
		} catch (e) {
			if (e instanceof BrowserActuationError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async reserveNativeWait(
		scope: BrowserScope,
		operationId: string,
		inputDigest: string,
		profile: BrowserProfile,
		nativeResumeUrl: string,
	): Promise<NativeWaitReceipt> {
		if (!this.exact(scope, profile)) throw denied();
		return Wait.parse(
			await this.native(scope, 'reserve-wait', {
				operationId,
				inputDigest,
				profileRef: profile.profileRef,
				policyRef: profile.policyRef,
				nativeResumeUrl,
			}),
		);
	}
	async verifyGoal(scope: BrowserScope, profile: BrowserProfile, target: string, goal: string) {
		if (!this.exact(scope, profile)) return false;
		return z
			.object({ allowed: z.literal(true) })
			.strict()
			.safeParse(
				await this.native(scope, 'authorize-goal', {
					profileRef: profile.profileRef,
					policyRef: profile.policyRef,
					mode: profile.mode,
					target,
					goal,
				}),
			).success;
	}
	async syncNative(
		scope: BrowserScope,
		request: Parameters<BrowserActuationAuthority['syncNative']>[1],
	): Promise<R15NativeReceipt> {
		return Receipt.parse(
			await this.native(scope, 'sync-wait', {
				...request,
				outputs: request.outputs.map(({ artifact, encodedBytes }) => ({ artifact, encodedBytes })),
			}),
		);
	}
}
