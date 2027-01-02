import { createHash, createPublicKey, randomUUID, verify, type KeyObject } from 'node:crypto';
import { isIP } from 'node:net';
import { z } from 'zod';

import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
import {
	ALLOWED_CDC_SOURCES,
	CdcIngestorError,
	type CdcAclDecision,
	type CdcAuthority,
	type CdcContentLoader,
	type CdcDlpAdapter,
	type CdcIndexAdapter,
	type CdcPrincipal,
	type CdcSourceLoader,
	type CdcSourceType,
} from './r03-f52-cdc-ingestor';

const Ref = z
	.string()
	.min(1)
	.max(255)
	.regex(/^[A-Za-z0-9_.:-]+$/);
const Dig = z.string().regex(/^[a-f0-9]{64}$/);
const Target = z.enum(['r24_meilisearch', 'r42_lightrag']);
const Key = z
	.object({ keyId: Dig, pem: z.string().max(4096), expiresAtMs: z.number().int().positive() })
	.strict();
const Gateway = z
	.object({
		base: z.string().url().max(2048),
		tokenEnv: z.string().regex(/^[A-Z][A-Z0-9_]{1,127}$/),
		keys: z.array(Key).min(1).max(8),
	})
	.strict();
const Binding = z
	.object({
		tenantId: Ref,
		sourceType: z.enum(ALLOWED_CDC_SOURCES),
		streamName: Ref,
		captureActors: z.array(Ref).min(1).max(100),
		targets: z.array(Target).min(1).max(2),
	})
	.strict();
const Config = z
	.object({
		bindings: z.array(Binding).min(1).max(1024),
		workers: z
			.array(z.object({ tenantId: Ref, actorId: Ref }).strict())
			.min(1)
			.max(256),
		source: Gateway,
		acl: Gateway,
		dlp: Gateway,
		r24: Gateway,
		r42: Gateway,
	})
	.strict();
type Binding = z.infer<typeof Binding>;
type Gateway = z.infer<typeof Gateway>;
type Purpose =
	| 'connector/page'
	| 'connector/content'
	| 'r22/acl'
	| 'r22/dlp'
	| 'index/lookup'
	| 'index/idempotency'
	| 'index/apply';
type Access = 'capture' | 'index' | 'read' | 'pause' | 'resume';
type NativeAcl = (principal: CdcPrincipal, access: Access) => Promise<boolean>;
const Wire = z
	.object({
		body: z
			.object({
				principal: z.object({ tenantId: Ref, actorId: Ref }).strict(),
				purpose: z.string(),
				requestDigest: Dig,
				nonce: z.string().uuid(),
				keyId: Dig,
				expiresAtMs: z.number().int().positive(),
				result: z.unknown(),
			})
			.strict(),
		signature: z.string().regex(/^[a-f0-9]{128}$/),
	})
	.strict();
const Lookup = z.discriminatedUnion('state', [
	z.object({ state: z.literal('absent') }).strict(),
	z.object({ state: z.literal('unknown') }).strict(),
	z.object({ state: z.literal('found'), receipt: z.unknown() }).strict(),
]);
const Acls = z
	.array(
		z
			.object({ eventId: Ref, documentId: Ref, aclVersion: Ref, tags: z.array(Ref).min(1).max(64) })
			.strict(),
	)
	.max(2000);
const unavailable = () =>
	new CdcIngestorError(503, 'CDC_PROVIDER_UNAVAILABLE', 'Trusted CDC provider unavailable.');
const denied = () =>
	new CdcIngestorError(403, 'CDC_PROVIDER_DENIED', 'Trusted CDC provider scope denied.');
export const cdcWireDigest = (value: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(value)).digest('hex');
const keyId = (key: KeyObject) =>
	createHash('sha256')
		.update(key.export({ type: 'spki', format: 'der' }))
		.digest('hex');
function gatewayUrl(base: string, purpose: Purpose) {
	const url = new URL(base),
		host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
	if (
		url.protocol !== 'https:' ||
		url.username ||
		url.password ||
		url.hash ||
		url.search ||
		isIP(host) ||
		host === 'localhost' ||
		host.endsWith('.local') ||
		host.endsWith('.localhost') ||
		!host.includes('.')
	)
		throw denied();
	url.pathname = url.pathname.replace(/\/?$/, '/') + purpose;
	return url;
}
function keys(gateway: Gateway) {
	const pins = new Map<string, { key: KeyObject; expiresAtMs: number }>();
	for (const pin of gateway.keys) {
		const key = createPublicKey(pin.pem);
		if (key.asymmetricKeyType !== 'ed25519' || keyId(key) !== pin.keyId || pins.has(pin.keyId))
			throw denied();
		pins.set(pin.keyId, { key, expiresAtMs: pin.expiresAtMs });
	}
	return pins;
}
async function boundedJson(response: Response) {
	const max = 8 * 1024 * 1024;
	if (!response.ok || !response.body || Number(response.headers.get('content-length') ?? 0) > max) {
		await response.body?.cancel().catch(() => {});
		throw unavailable();
	}
	const reader = response.body.getReader();
	let count = 0;
	const chunks: Uint8Array[] = [];
	try {
		while (true) {
			const next = await reader.read();
			if (next.done) break;
			count += next.value.byteLength;
			if (count > max) throw unavailable();
			chunks.push(next.value);
		}
		return JSON.parse(Buffer.concat(chunks, count).toString('utf8')) as unknown;
	} finally {
		await reader.cancel().catch(() => {});
	}
}
export class ConfiguredCdcGateway implements CdcAuthority {
	private readonly config: z.infer<typeof Config>;
	private readonly pins: Map<Gateway, ReturnType<typeof keys>>;
	constructor(
		raw: string,
		private readonly actor: CdcPrincipal,
		private readonly secret: (name: string) => string | undefined,
		private readonly nativeAcl: NativeAcl,
		private readonly transport: typeof fetch = fetch,
		private readonly clock: () => number = Date.now,
	) {
		if (Buffer.byteLength(raw, 'utf8') > 2 * 1024 * 1024) throw denied();
		this.config = Config.parse(JSON.parse(raw));
		const names = new Set<string>(),
			workerTenants = new Set<string>();
		for (const b of this.config.bindings) {
			const name = canonicalNrj8nJson([b.tenantId, b.sourceType, b.streamName]);
			if (
				names.has(name) ||
				new Set(b.captureActors).size !== b.captureActors.length ||
				new Set(b.targets).size !== b.targets.length
			)
				throw denied();
			names.add(name);
		}
		for (const w of this.config.workers) {
			if (workerTenants.has(w.tenantId)) throw denied();
			workerTenants.add(w.tenantId);
		}
		if (this.config.bindings.some((b) => !workerTenants.has(b.tenantId))) throw denied();
		const gateways = [
			this.config.source,
			this.config.acl,
			this.config.dlp,
			this.config.r24,
			this.config.r42,
		];
		this.pins = new Map(
			gateways.map((g) => {
				gatewayUrl(g.base, 'connector/page');
				return [g, keys(g)];
			}),
		);
		// Distinct provider trust roots and credentials; a connector cannot
		// forge R22 decisions or external indexing acknowledgements.
		if (
			new Set(gateways.map((g) => g.tokenEnv)).size !== gateways.length ||
			new Set(gateways.flatMap((g) => g.keys.map((k) => k.keyId))).size !==
				gateways.reduce((n, g) => n + g.keys.length, 0)
		)
			throw denied();
	}
	private binding(
		principal: CdcPrincipal,
		sourceType: CdcSourceType,
		streamName: string,
	): Binding | undefined {
		if (principal.tenantId !== this.actor.tenantId) return;
		return this.config.bindings.find(
			(b) =>
				b.tenantId === principal.tenantId &&
				b.sourceType === sourceType &&
				b.streamName === streamName,
		);
	}
	async authorizeWorker(principal: CdcPrincipal) {
		return (
			principal.tenantId === this.actor.tenantId &&
			principal.actorId === this.actor.actorId &&
			this.config.workers.some(
				(w) => w.tenantId === principal.tenantId && w.actorId === principal.actorId,
			) &&
			this.config.bindings.some((b) => b.tenantId === principal.tenantId) &&
			(await this.nativeAcl(principal, 'index'))
		);
	}
	async authorizeStream(
		principal: CdcPrincipal,
		sourceType: CdcSourceType,
		streamName: string,
		action: Access,
	) {
		const b = this.binding(principal, sourceType, streamName);
		if (!b) return false;
		if (action === 'index') return await this.authorizeWorker(principal);
		return b.captureActors.includes(principal.actorId) && (await this.nativeAcl(principal, action));
	}
	private async call(
		g: Gateway,
		principal: CdcPrincipal,
		purpose: Purpose,
		request: unknown,
		signal?: AbortSignal,
	): Promise<unknown> {
		if (principal.tenantId !== this.actor.tenantId) throw denied();
		const token = this.secret(g.tokenEnv);
		if (!token || !/^[!-~]{32,8192}$/.test(token)) throw unavailable();
		const nonce = randomUUID(),
			requestDigest = cdcWireDigest(request);
		const timeout = AbortSignal.timeout(5000),
			combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
		try {
			const raw = await boundedJson(
				await this.transport(gatewayUrl(g.base, purpose), {
					method: 'POST',
					headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
					body: canonicalNrj8nJson({ principal, purpose, nonce, requestDigest, request }),
					redirect: 'error',
					signal: combined,
				}),
			);
			const { body, signature } = Wire.parse(raw),
				pin = this.pins.get(g)?.get(body.keyId),
				now = this.clock();
			if (
				combined.aborted ||
				body.principal.tenantId !== principal.tenantId ||
				body.principal.actorId !== principal.actorId ||
				body.purpose !== purpose ||
				body.nonce !== nonce ||
				body.requestDigest !== requestDigest ||
				!pin ||
				pin.expiresAtMs < now ||
				body.expiresAtMs < now ||
				body.expiresAtMs > now + 30000 ||
				body.expiresAtMs > pin.expiresAtMs
			)
				throw denied();
			if (
				!verify(
					null,
					Buffer.from(canonicalNrj8nJson(['nrj8n-f52-gateway-v1', body])),
					pin.key,
					Buffer.from(signature, 'hex'),
				)
			)
				throw denied();
			return body.result;
		} catch (error) {
			if (error instanceof CdcIngestorError) throw error;
			throw unavailable();
		}
	}
	readonly loadPage: CdcSourceLoader = async (principal, range, signal) => {
		const b = this.binding(principal, range.sourceType, range.streamName);
		if (
			!b ||
			principal.actorId !== this.actor.actorId ||
			!(await this.authorizeStream(principal, range.sourceType, range.streamName, 'capture')) ||
			range.targets.some((target) => !b.targets.includes(target))
		)
			throw denied();
		return await this.call(this.config.source, principal, 'connector/page', range, signal);
	};
	async resolveAcls(
		principal: CdcPrincipal,
		sourceType: CdcSourceType,
		streamName: string,
		records: Parameters<CdcAuthority['resolveAcls']>[3],
	): Promise<readonly CdcAclDecision[]> {
		if (!(await this.authorizeStream(principal, sourceType, streamName, 'capture'))) throw denied();
		return Acls.parse(
			await this.call(this.config.acl, principal, 'r22/acl', { sourceType, streamName, records }),
		);
	}
	readonly loadContent: CdcContentLoader = async ({ signal, ...request }) => {
		if (
			request.tenantId !== this.actor.tenantId ||
			!(await this.authorizeStream(this.actor, request.sourceType, request.streamName, 'index'))
		)
			throw denied();
		return z
			.object({ text: z.string().max(65536) })
			.strict()
			.parse(await this.call(this.config.source, this.actor, 'connector/content', request, signal))
			.text;
	};
	readonly scrub: CdcDlpAdapter = async ({ signal, ...request }) => {
		if (request.tenantId !== this.actor.tenantId || !(await this.authorizeWorker(this.actor)))
			throw denied();
		return await this.call(this.config.dlp, this.actor, 'r22/dlp', request, signal);
	};
	readonly index: CdcIndexAdapter = async ({ signal, ...request }) => {
		const binding = this.binding(this.actor, request.sourceType, request.streamName);
		if (
			!binding ||
			request.tenantId !== this.actor.tenantId ||
			!binding.targets.includes(request.target) ||
			!(await this.authorizeWorker(this.actor))
		)
			throw denied();
		const gateway = request.target === 'r24_meilisearch' ? this.config.r24 : this.config.r42;
		const scope = {
			tenantId: request.tenantId,
			sourceType: request.sourceType,
			streamName: request.streamName,
			eventId: request.eventId,
			documentId: request.documentId,
			sourceRevision: request.sourceRevision,
			sourceOrder: request.sourceOrder,
			target: request.target,
			operation: request.operation,
			operationId: request.operationId,
			redactedDigest: request.redactedDigest,
			aclVersion: request.aclVersion,
			aclTags: request.aclTags,
		};
		const lookup = Lookup.parse(
			await this.call(gateway, this.actor, 'index/lookup', scope, signal),
		);
		if (lookup.state === 'unknown') throw unavailable();
		if (lookup.state === 'found') return lookup.receipt;
		const result = z
			.object({ idempotent: z.literal(true) })
			.strict()
			.parse(await this.call(gateway, this.actor, 'index/idempotency', scope, signal));
		if (!result.idempotent || signal.aborted || !(await this.authorizeWorker(this.actor)))
			throw denied();
		return await this.call(gateway, this.actor, 'index/apply', request, signal);
	};
}
