import { createPrivateKey, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	EmbedScope,
	HostApp,
	NativeOrigin,
	embedKeyId,
	embedSha256,
	type EmbedScope as Scope,
} from './r03-f55-embed-protocol';
import {
	EmbeddedIpaasError,
	type EmbedAuthority,
	type EmbedRegistration,
	type EmbedOAuthProvider,
	type EmbedConnectionReceipt,
	type EmbedCompileReceipt,
	type EmbedDispatchReceipt,
	type CreateEmbeddedIpaasSchema,
} from './r03-f55-embedded-ipaas';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/);
const SecureUrl = z
	.string()
	.max(1024)
	.refine((s) => {
		try {
			const u = new URL(s);
			return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash;
		} catch {
			return false;
		}
	});
const ScopeList = z
		.array(EmbedScope)
		.min(1)
		.max(6)
		.refine((s) => new Set(s).size === s.length),
	OriginList = z
		.array(NativeOrigin)
		.min(1)
		.max(20)
		.refine((s) => new Set(s).size === s.length);
const Provider = z
	.object({
		providerRef: Ref,
		authorizationUrl: SecureUrl,
		tokenUrl: SecureUrl,
		clientId: z.string().min(1).max(256),
		clientSecretEnv: Env.optional(),
		redirectUri: SecureUrl,
		scopes: z
			.array(z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/))
			.min(1)
			.max(30),
		pkceRequired: z.literal(true),
	})
	.strict();
const Profile = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		customerId: Ref,
		hostApp: HostApp,
		profileRef: Ref,
		brandName: z.string().min(1).max(120),
		allowedOrigins: OriginList,
		allowedScopes: ScopeList,
		monthlyQuota: z.number().int().min(1).max(10000000),
		adminActorIds: z.array(Ref).min(1).max(100),
		workerActorIds: z.array(Ref).max(50),
		actorGrants: z
			.array(z.object({ actorId: Ref, origins: OriginList, scopes: ScopeList }).strict())
			.max(1000),
		providers: z.array(Provider).max(30),
	})
	.strict();
const PublicKey = z
	.object({ pem: z.string().max(512), keyId: Digest, expiresAtMs: z.number().int().positive() })
	.strict();
const Config = z
	.object({
		issuer: Ref,
		signKeyEnv: Env,
		pkceEncryptionKeyEnv: Env,
		bridgeBase: SecureUrl,
		bridgeSecretEnv: Env,
		bridgeKeys: z.array(PublicKey).min(1).max(20),
		verifyKeys: z.array(PublicKey).min(1).max(20),
		profiles: z.array(Profile).max(200),
	})
	.strict();
type Profile = z.infer<typeof Profile>;
type Principal = { tenantId: string; actorId: string };
type Provider = z.infer<typeof Provider>;
const Body = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		customerId: Ref,
		hostApp: HostApp,
		registrationId: z.string().uuid(),
		actorId: Ref,
		purpose: Ref,
		requestDigest: Digest,
		keyId: Digest,
		expiresAtMs: z.number().int().positive(),
		result: z.unknown(),
	})
	.strict();
const Signed = z.object({ body: Body, signature: z.string().regex(/^[a-f0-9]{128}$/) }).strict();
const Connection = z
	.object({ credentialRef: Ref, accountRef: Ref, providerRef: Ref, operationRef: Ref })
	.strict();
const Compile = z
	.object({
		compileId: Ref,
		compilerDigest: Digest,
		dagDigest: Digest,
		cost: z.number().int().min(1).max(10000000),
		expiresAtMs: z.number().int().positive(),
	})
	.strict();
const Dispatch = z
	.object({
		executionId: Ref,
		compileId: Ref,
		compilerDigest: Digest,
		operationRef: Digest,
		status: z.literal('accepted'),
	})
	.strict();
const Token = z
	.object({
		access_token: z.string().min(1).max(16384),
		token_type: z.string().refine((s) => s.toLowerCase() === 'bearer'),
		refresh_token: z.string().min(1).max(16384).optional(),
		expires_in: z.number().int().positive().max(31536000).optional(),
		scope: z.string().max(8192).optional(),
		id_token: z.string().max(16384).optional(),
	})
	.passthrough();
const hash = (v: unknown) => embedSha256(canonicalNrj8nJson(v)),
	unavailable = () =>
		new EmbeddedIpaasError(
			503,
			'EMBED_NATIVE_UNAVAILABLE',
			'Configured native embedded authority unavailable.',
		),
	denied = () =>
		new EmbeddedIpaasError(
			403,
			'EMBED_SCOPE_DENIED',
			'Configured native embedded authority denied the scope.',
		);
function profileRef(p: Profile) {
	return {
		tenantId: p.tenantId,
		workspaceId: p.workspaceId,
		customerId: p.customerId,
		hostApp: p.hostApp,
		profileRef: p.profileRef,
		brandName: p.brandName,
		allowedOrigins: p.allowedOrigins,
		allowedScopes: p.allowedScopes,
		monthlyQuota: p.monthlyQuota,
	};
}
function exactProfile(r: EmbedRegistration, p: Profile) {
	const { registrationId: _id, ...scope } = r;
	return hash(scope) === hash(profileRef(p));
}
async function jsonBody(response: Response, max = 1024 * 1024) {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		chunks: Uint8Array[] = [];
	let length = 0;
	try {
		for (;;) {
			const item = await reader.read();
			if (item.done) break;
			length += item.value.length;
			if (length > max) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(item.value);
		}
	} finally {
		reader.releaseLock();
	}
	return JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
	) as unknown;
}
/** The only external URLs and provider/client/issuer identities come from
 * administrator-controlled deployment configuration, not embed clients. */
export class ConfiguredEmbedAuthority implements EmbedAuthority {
	readonly issuer: string;
	readonly signKey: KeyObject;
	readonly pkceKey: Buffer;
	private readonly config: z.infer<typeof Config>;
	private readonly bridgeKeyMap = new Map<string, KeyObject>();
	private readonly jwtKeyMap = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly readSecret: (env: string) => string | undefined,
		private readonly nativeAdmin: (p: Principal, workspaceId: string) => Promise<boolean>,
		private readonly fetcher: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 1024 * 1024) throw unavailable();
		this.config = Config.parse(JSON.parse(raw) as unknown);
		this.issuer = this.config.issuer;
		const signPem = readSecret(this.config.signKeyEnv),
			pkce = readSecret(this.config.pkceEncryptionKeyEnv);
		if (!signPem || !pkce || !/^[a-f0-9]{64}$/.test(pkce)) throw unavailable();
		this.signKey = createPrivateKey(signPem);
		this.pkceKey = Buffer.from(pkce, 'hex');
		for (const [records, map] of [
			[this.config.bridgeKeys, this.bridgeKeyMap],
			[this.config.verifyKeys, this.jwtKeyMap],
		] as const) {
			for (const k of records) {
				if (map.has(k.keyId) || !k.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw unavailable();
				const pub = createPublicKey(k.pem);
				if (embedKeyId(pub) !== k.keyId) throw unavailable();
				map.set(k.keyId, pub);
			}
		}
		if (!this.verifyKey(embedKeyId(this.signKey))) throw unavailable();
		const ids = this.config.profiles.map((p) =>
			hash([p.tenantId, p.workspaceId, p.customerId, p.hostApp, p.profileRef]),
		);
		if (new Set(ids).size !== ids.length) throw unavailable();
		for (const p of this.config.profiles) this.validateProfile(p);
	}
	private validateProfile(p: Profile) {
		if (
			new Set(p.actorGrants.map((a) => a.actorId)).size !== p.actorGrants.length ||
			new Set(p.providers.map((x) => x.providerRef)).size !== p.providers.length
		)
			throw unavailable();
		for (const actor of p.actorGrants) {
			if (
				!actor.origins.every((x) => p.allowedOrigins.includes(x)) ||
				!actor.scopes.every((x) => p.allowedScopes.includes(x))
			)
				throw unavailable();
		}
		for (const provider of p.providers) {
			if (
				!p.allowedOrigins.includes(new URL(provider.redirectUri).origin) ||
				new Set(provider.scopes).size !== provider.scopes.length
			)
				throw unavailable();
		}
	}
	verifyKey = (keyId: string) =>
		this.config.verifyKeys.some((k) => k.keyId === keyId && k.expiresAtMs > Date.now())
			? this.jwtKeyMap.get(keyId)
			: undefined;
	private profile(r: EmbedRegistration) {
		return this.config.profiles.find((p) => exactProfile(r, p));
	}
	private secret(name: string) {
		const value = this.readSecret(name);
		if (
			!value ||
			value.length > 8192 ||
			Array.from(value).some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)
		)
			throw unavailable();
		return value;
	}
	async resolveProfile(p: Principal, input: z.infer<typeof CreateEmbeddedIpaasSchema>) {
		const row = this.config.profiles.find(
			(r) =>
				r.tenantId === p.tenantId &&
				r.workspaceId === input.workspaceId &&
				r.customerId === input.customerId &&
				r.hostApp === input.hostApp &&
				r.profileRef === input.profileRef &&
				r.adminActorIds.includes(p.actorId),
		);
		return row && (await this.nativeAdmin(p, row.workspaceId)) ? profileRef(row) : null;
	}
	async admin(p: Principal, r: EmbedRegistration) {
		const profile = this.profile(r);
		return (
			!!profile &&
			r.tenantId === p.tenantId &&
			profile.adminActorIds.includes(p.actorId) &&
			(await this.nativeAdmin(p, r.workspaceId))
		);
	}
	async worker(p: Principal, r: EmbedRegistration) {
		return p.tenantId === r.tenantId && !!this.profile(r)?.workerActorIds.includes(p.actorId);
	}
	async allowActor(r: EmbedRegistration, actorId: string, origin: string, scopes: Scope[]) {
		const p = this.profile(r),
			grant = p?.actorGrants.find((g) => g.actorId === actorId);
		if (!grant || !grant.origins.includes(origin) || !scopes.every((s) => grant.scopes.includes(s)))
			return false;
		const raw = await this.bridge(
			r,
			actorId,
			'authorize',
			{ origin, scopes: [...scopes].sort() },
			true,
		);
		return (
			raw !== null &&
			z
				.object({ allowed: z.literal(true) })
				.strict()
				.safeParse(raw).success
		);
	}
	private async bridge(
		r: EmbedRegistration,
		actorId: string,
		purpose: string,
		request: unknown,
		missing = false,
	) {
		if (!this.profile(r)) throw denied();
		const credential = this.secret(this.config.bridgeSecretEnv),
			controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 15000),
			requestDigest = hash(request);
		try {
			const response = await this.fetcher(
				this.config.bridgeBase.replace(/\/$/, '') + '/' + purpose,
				{
					method: 'POST',
					headers: {
						'Cache-Control': 'no-store',
						Authorization: 'Bearer ' + credential,
						'Content-Type': 'application/json',
						Accept: 'application/json',
					},
					body: canonicalNrj8nJson({ binding: r, actorId, request }),
					redirect: 'error',
					signal: controller.signal,
				},
			);
			if (response.status === 404 && missing) {
				await response.body?.cancel();
				return null;
			}
			if (response.status === 403) {
				await response.body?.cancel();
				throw denied();
			}
			if (!response.ok) throw unavailable();
			const value = Signed.parse(await jsonBody(response)),
				b = value.body,
				key = this.bridgeKeyMap.get(b.keyId),
				record = this.config.bridgeKeys.find((k) => k.keyId === b.keyId),
				now = Date.now();
			if (
				!key ||
				!record ||
				record.expiresAtMs <= now ||
				b.expiresAtMs <= now ||
				b.expiresAtMs > now + 300000 ||
				b.tenantId !== r.tenantId ||
				b.customerId !== r.customerId ||
				b.workspaceId !== r.workspaceId ||
				b.registrationId !== r.registrationId ||
				b.hostApp !== r.hostApp ||
				b.actorId !== actorId ||
				b.purpose !== purpose ||
				b.requestDigest !== requestDigest ||
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-embed-bridge-v1', b])),
					key,
					Buffer.from(value.signature, 'hex'),
				)
			)
				throw denied();
			return b.result;
		} catch (e) {
			if (e instanceof EmbeddedIpaasError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async oauthProvider(r: EmbedRegistration, _actorId: string, providerRef: string) {
		const p = this.profile(r)?.providers.find((x) => x.providerRef === providerRef);
		return p
			? {
					providerRef: p.providerRef,
					authorizationUrl: p.authorizationUrl,
					clientId: p.clientId,
					redirectUri: p.redirectUri,
					scopes: p.scopes,
					pkceRequired: p.pkceRequired,
				}
			: null;
	}
	private async exchange(provider: Provider, code: string, verifier: string) {
		const params = new URLSearchParams({
			grant_type: 'authorization_code',
			code,
			client_id: provider.clientId,
			redirect_uri: provider.redirectUri,
			code_verifier: verifier,
		});
		if (provider.clientSecretEnv)
			params.set('client_secret', this.secret(provider.clientSecretEnv));
		const controller = new AbortController(),
			timer = setTimeout(() => controller.abort(), 15000);
		try {
			const response = await this.fetcher(provider.tokenUrl, {
				method: 'POST',
				headers: {
					'Cache-Control': 'no-store',
					'Content-Type': 'application/x-www-form-urlencoded',
					Accept: 'application/json',
				},
				body: params,
				redirect: 'error',
				signal: controller.signal,
			});
			if (!response.ok) throw unavailable();
			const value = Token.parse(await jsonBody(response, 131072));
			if (
				value.scope !== undefined &&
				!provider.scopes.every((s) => value.scope?.split(/\s+/).includes(s))
			)
				throw denied();
			const { access_token, token_type, refresh_token, expires_in, scope, id_token } = value;
			return {
				access_token,
				token_type,
				...(refresh_token ? { refresh_token } : {}),
				...(expires_in ? { expires_in } : {}),
				...(scope ? { scope } : {}),
				...(id_token ? { id_token } : {}),
			};
		} catch (e) {
			if (e instanceof EmbeddedIpaasError) throw e;
			throw unavailable();
		} finally {
			clearTimeout(timer);
		}
	}
	async exchangeOAuth(
		r: EmbedRegistration,
		actorId: string,
		provider: EmbedOAuthProvider,
		input: { operationRef: string; code: string; verifier: string },
	): Promise<EmbedConnectionReceipt> {
		const p = this.profile(r)?.providers.find((x) => x.providerRef === provider.providerRef);
		if (
			!p ||
			p.authorizationUrl !== provider.authorizationUrl ||
			p.redirectUri !== provider.redirectUri ||
			p.clientId !== provider.clientId ||
			!p.pkceRequired
		)
			throw denied();
		// Authorization-code exchange is sent directly to the pinned provider.
		// Raw tokens travel only to the trusted native credential vault bridge.
		// No JSON response, audit entry, SQL row or embed client receives tokens.
		const tokens = await this.exchange(p, input.code, input.verifier),
			raw = await this.bridge(r, actorId, 'oauth-store', {
				providerRef: p.providerRef,
				operationRef: input.operationRef,
				redirectUri: p.redirectUri,
				tokens,
			});
		return Connection.parse(raw);
	}
	async lookupOAuth(
		r: EmbedRegistration,
		actorId: string,
		providerRef: string,
		operationRef: string,
	): Promise<EmbedConnectionReceipt | null> {
		const raw = await this.bridge(r, actorId, 'oauth-lookup', { providerRef, operationRef }, true);
		return raw === null ? null : Connection.parse(raw);
	}
	async compile(
		r: EmbedRegistration,
		actorId: string,
		input: Parameters<EmbedAuthority['compile']>[2],
	): Promise<EmbedCompileReceipt> {
		// Native F01 compiler validates exact graph, customer-bound credential
		// refs, DLP/policy and cost. No client-provided budget or fake compile ID.
		const raw = await this.bridge(r, actorId, 'compile', input);
		return Compile.parse(raw);
	}
	async dispatch(
		r: EmbedRegistration,
		actorId: string,
		input: Parameters<EmbedAuthority['dispatch']>[2],
	): Promise<EmbedDispatchReceipt> {
		const raw = await this.bridge(r, actorId, 'dispatch', input);
		return Dispatch.parse(raw);
	}
	async revokeCredential(
		r: EmbedRegistration,
		actorId: string,
		credentialRef: string,
		operationRef: string,
	) {
		const raw = await this.bridge(r, actorId, 'oauth-revoke', { credentialRef, operationRef });
		return z
			.object({ revoked: z.literal(true) })
			.strict()
			.parse(raw).revoked;
	}
}
