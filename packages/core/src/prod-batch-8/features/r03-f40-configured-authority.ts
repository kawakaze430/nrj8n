import { createPublicKey, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
	PLATFORM_WORKFLOW_REPOS,
	platformDigest,
	validateP3Contract,
	type PipelineRepo,
	type PlatformPrincipal,
	type PlatformStage,
	type PlatformOidcClaims,
	type PlatformAuthorizationReceipt,
} from './r03-f40-platform-protocol';
import {
	PlatformIntegrationError,
	type PlatformAuthority,
	type PlatformOperation,
} from './r03-f40-platform-integration';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Sig = z.string().regex(/^[a-f0-9]{128}$/),
	Time = z.number().int().positive(),
	Repo = z.enum(PLATFORM_WORKFLOW_REPOS);
const Url = z
	.string()
	.max(1024)
	.refine((value) => {
		try {
			const u = new URL(value);
			return (
				u.protocol === 'https:' &&
				u.username === '' &&
				u.password === '' &&
				u.hash === '' &&
				u.search === ''
			);
		} catch {
			return false;
		}
	});
const Env = z.string().regex(/^[A-Z][A-Z0-9_]{0,127}$/);
const PublicKey = z
	.object({ keyId: Ref, pem: z.string().min(40).max(4096), expiresAtMs: Time })
	.strict();
const Endpoint = z.object({ url: Url, credentialEnv: Env }).strict();
const Config = z
	.object({
		issuer: Url,
		oidcKeys: z.array(PublicKey).min(1).max(20),
		rebacKeys: z.array(PublicKey).min(1).max(20),
		authorizeUrl: Url,
		grantCheck: Endpoint,
		providers: z
			.array(
				z.object({ repo: Repo, probe: Endpoint, keys: z.array(PublicKey).min(1).max(20) }).strict(),
			)
			.max(8),
		profiles: z
			.array(
				z
					.object({
						tenantId: Ref,
						workspaceId: Ref,
						profileRef: Ref,
						stages: z
							.array(
								z
									.object({ repo: Repo, dependsOn: z.array(Repo).max(7), contractRef: Ref })
									.strict(),
							)
							.length(8),
					})
					.strict(),
			)
			.max(100),
		workers: z
			.array(
				z
					.object({ tenantId: Ref, actorId: Ref, workspaceIds: z.array(Ref).min(1).max(100) })
					.strict(),
			)
			.max(100),
		dispatch: z.object({ lookup: Endpoint, idempotency: Endpoint, accept: Endpoint }).strict(),
	})
	.strict();
const Authorization = z
	.object({
		body: z
			.object({
				tenantId: Ref,
				actorId: Ref,
				workspaceId: Ref,
				tokenDigest: Digest,
				action: z.enum(['bootstrap', 'invoke', 'detach']),
				requestDigest: Digest,
				decisionId: Ref,
				policyRevision: Ref,
				issuedAtMs: Time,
				expiresAtMs: Time,
				grantRef: Ref,
				keyId: Ref,
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const Probe = z
	.object({
		body: z
			.object({
				tenantId: Ref,
				workspaceId: Ref,
				actorId: Ref,
				planDigest: Digest,
				authorizationDigest: Digest,
				repo: Repo,
				contractRef: Ref,
				status: z.enum(['available', 'unavailable']),
				traceparent: z.string().max(64),
				issuedAtMs: Time,
				expiresAtMs: Time,
				keyId: Ref,
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const Dispatch = z
	.object({
		body: z
			.object({
				tenantId: Ref,
				workspaceId: Ref,
				bindingId: Ref,
				operationId: Digest,
				requestDigest: Digest,
				traceparent: z.string().max(64),
				providerRunRef: Ref,
				acceptedAtMs: Time,
				keyId: Ref,
			})
			.strict(),
		signature: Sig,
	})
	.strict();
const Lookup = z.discriminatedUnion('state', [
	z.object({ state: z.literal('absent') }).strict(),
	z.object({ state: z.literal('unknown') }).strict(),
	Dispatch.extend({ state: z.literal('found') }).strict(),
]);
type ConfiguredEndpoint = z.infer<typeof Endpoint>;
class PeerUnavailable extends PlatformIntegrationError {
	constructor(message: string) {
		super(503, 'OWNxx_PROVIDER_UNAVAILABLE', message);
	}
}
class PeerDenied extends Error {}
/** HTTPS-only thin transport. All URLs and credential names originate from
 * trusted server deployment configuration, never JWTs, workflows or payloads.
 * Redirects are forbidden; response streaming is bounded before JSON parsing. */
export class ConfiguredPlatformAuthority implements PlatformAuthority {
	readonly issuer: string;
	private readonly config: z.infer<typeof Config>;
	private readonly keys = new Map<string, KeyObject>();
	constructor(
		raw: string,
		private readonly readCredential: (name: string) => string | undefined,
		private readonly checkLocal: (p: PlatformPrincipal, signal: AbortSignal) => Promise<boolean>,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 512 * 1024)
			throw Error('Platform trust configuration unavailable.');
		this.config = Config.parse(JSON.parse(raw) as unknown);
		this.issuer = this.config.issuer;
		const unique = (values: string[]) => {
			if (new Set(values).size !== values.length)
				throw Error('Duplicate platform configuration scope.');
		};
		unique(this.config.providers.map((p) => p.repo));
		unique(
			this.config.profiles.map((p) => platformDigest([p.tenantId, p.workspaceId, p.profileRef])),
		);
		unique(this.config.workers.map((p) => platformDigest([p.tenantId, p.actorId])));
		for (const p of this.config.profiles) validateP3Contract(p.stages);
		const add = (scope: string, keys: Array<z.infer<typeof PublicKey>>, rsa: boolean) => {
			unique(keys.map((k) => k.keyId));
			for (const k of keys) {
				if (!k.pem.startsWith('-----BEGIN PUBLIC KEY-----'))
					throw Error('Platform verification keys must be SPKI public keys.');
				const key = createPublicKey(k.pem);
				if (
					key.type !== 'public' ||
					(rsa
						? key.asymmetricKeyType !== 'rsa' ||
							(key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048
						: key.asymmetricKeyType !== 'ed25519')
				)
					throw Error('Invalid platform verification key algorithm.');
				this.keys.set(scope + ':' + k.keyId, key);
			}
		};
		add('oidc', this.config.oidcKeys, true);
		add('rebac', this.config.rebacKeys, false);
		for (const p of this.config.providers) add(p.repo, p.keys, false);
	}
	private key(scope: string, keys: Array<z.infer<typeof PublicKey>>, id: string): KeyObject | null {
		const k = keys.find((v) => v.keyId === id);
		return k && k.expiresAtMs > Date.now() ? (this.keys.get(scope + ':' + id) ?? null) : null;
	}
	async resolveOidcKey(id: string, signal: AbortSignal): Promise<KeyObject | null> {
		return await Promise.resolve(
			signal.aborted ? null : this.key('oidc', this.config.oidcKeys, id),
		);
	}
	async resolveRebacSigner(id: string, signal: AbortSignal): Promise<KeyObject | null> {
		return await Promise.resolve(
			signal.aborted ? null : this.key('rebac', this.config.rebacKeys, id),
		);
	}
	async resolveRepoSigner(
		repo: PipelineRepo,
		id: string,
		signal: AbortSignal,
	): Promise<KeyObject | null> {
		return await Promise.resolve(
			signal.aborted
				? null
				: this.key(repo, this.config.providers.find((p) => p.repo === repo)?.keys ?? [], id),
		);
	}
	async resolveProfile(
		p: PlatformPrincipal,
		profileRef: string,
		signal: AbortSignal,
	): Promise<PlatformStage[] | null> {
		return await Promise.resolve(
			signal.aborted
				? null
				: (this.config.profiles.find(
						(x) =>
							x.tenantId === p.tenantId &&
							x.workspaceId === p.workspaceId &&
							x.profileRef === profileRef,
					)?.stages ?? null),
		);
	}
	async localReady(p: PlatformPrincipal, signal: AbortSignal) {
		return await this.checkLocal(p, signal);
	}
	async authorizeWorker(
		p: { tenantId: string; actorId: string },
		workspaceId?: string,
	): Promise<boolean> {
		const worker = this.config.workers.find(
			(x) => x.tenantId === p.tenantId && x.actorId === p.actorId,
		);
		return await Promise.resolve(
			!!worker && (workspaceId === undefined || worker.workspaceIds.includes(workspaceId)),
		);
	}
	private credential(endpoint: ConfiguredEndpoint) {
		const value = this.readCredential(endpoint.credentialEnv);
		if (
			!value ||
			value.length > 8192 ||
			Array.from(value).some((c) => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)
		)
			throw new PeerUnavailable('Native provider credential unavailable.');
		return value;
	}
	private async json(
		url: string,
		bearer: string,
		payload: unknown,
		signal: AbortSignal,
	): Promise<unknown> {
		if (signal.aborted) throw new PeerUnavailable('Native provider deadline expired.');
		// No token, URL, response body or provider internal details are emitted on errors.
		let response: Response;
		try {
			response = await this.transport(url, {
				method: 'POST',
				headers: {
					'Cache-Control': 'no-store',
					Authorization: 'Bearer ' + bearer,
					'Content-Type': 'application/json',
					Accept: 'application/json',
				},
				body: JSON.stringify(payload),
				redirect: 'error',
				signal,
			});
		} catch {
			throw new PeerUnavailable('Native platform provider unavailable.');
		}
		if (response.status === 401 || response.status === 403) {
			await response.body?.cancel();
			throw new PeerDenied('Native provider authorization denied.');
		}
		if (
			!response.ok ||
			!response.headers.get('content-type')?.toLowerCase().startsWith('application/json') ||
			!response.body
		) {
			await response.body?.cancel();
			throw new PeerUnavailable('Native provider returned no valid evidence.');
		}
		const reader = response.body.getReader();
		let bytes = 0;
		const chunks: Uint8Array[] = [];
		try {
			for (;;) {
				const item = await reader.read();
				if (item.done) break;
				bytes += item.value.byteLength;
				if (bytes > 65536) {
					await reader.cancel();
					throw new PeerUnavailable('Native provider response exceeds bound.');
				}
				chunks.push(item.value);
			}
			return JSON.parse(
				new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
			) as unknown;
		} catch {
			throw new PeerUnavailable('Native provider evidence unavailable or malformed.');
		} finally {
			reader.releaseLock();
		}
	}
	async authorizeOidc(
		token: string,
		claims: PlatformOidcClaims,
		action: PlatformAuthorizationReceipt['action'],
		requestDigest: string,
		signal: AbortSignal,
	) {
		try {
			return Authorization.parse(
				await this.json(
					this.config.authorizeUrl,
					token,
					{
						tenantId: claims.tenantId,
						workspaceId: claims.workspaceId,
						actorId: claims.sub,
						action,
						requestDigest,
					},
					signal,
				),
			);
		} catch (e) {
			if (e instanceof PeerDenied) return null;
			throw new PeerUnavailable('Native R22 authorization evidence unavailable.');
		}
	}
	async probe(
		p: PlatformPrincipal,
		stage: PlatformStage,
		planDigest: string,
		traceparent: string,
		signal: AbortSignal,
	) {
		const provider = this.config.providers.find((x) => x.repo === stage.repo);
		if (!provider) return null;
		try {
			return Probe.parse(
				await this.json(
					provider.probe.url,
					this.credential(provider.probe),
					{ principal: p, stage, planDigest, traceparent },
					signal,
				),
			);
		} catch (e) {
			if (e instanceof PeerDenied) return null;
			throw e;
		}
	}
	async checkGrant(
		op: PlatformOperation,
		signal: AbortSignal,
	): Promise<'valid' | 'revoked' | 'unavailable'> {
		const endpoint = this.config.grantCheck;
		try {
			const value = z
				.object({
					state: z.enum(['valid', 'revoked', 'unavailable']),
					operationId: Digest,
					requestDigest: Digest,
				})
				.strict()
				.parse(await this.json(endpoint.url, this.credential(endpoint), op, signal));
			return value.operationId === op.operationId && value.requestDigest === op.requestDigest
				? value.state
				: 'unavailable';
		} catch (e) {
			return e instanceof PeerDenied ? 'revoked' : 'unavailable';
		}
	}
	async lookup(
		op: PlatformOperation,
		signal: AbortSignal,
	): ReturnType<PlatformAuthority['lookup']> {
		const endpoint = this.config.dispatch.lookup;
		try {
			return Lookup.parse(await this.json(endpoint.url, this.credential(endpoint), op, signal));
		} catch {
			return { state: 'unknown' };
		}
	}
	async canDispatchIdempotently(op: PlatformOperation, signal: AbortSignal) {
		const endpoint = this.config.dispatch.idempotency;
		try {
			const value = z
				.object({
					operationId: Digest,
					requestDigest: Digest,
					idempotencyEnforced: z.literal(true),
				})
				.strict()
				.parse(await this.json(endpoint.url, this.credential(endpoint), op, signal));
			return value.operationId === op.operationId && value.requestDigest === op.requestDigest;
		} catch {
			return false;
		}
	}
	async dispatch(op: PlatformOperation, signal: AbortSignal) {
		const endpoint = this.config.dispatch.accept;
		return Dispatch.parse(await this.json(endpoint.url, this.credential(endpoint), op, signal));
	}
}
