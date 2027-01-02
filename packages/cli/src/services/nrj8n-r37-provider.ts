import { Service } from '@n8n/di';
import {
	createHash,
	createHmac,
	createPrivateKey,
	createPublicKey,
	randomUUID,
	timingSafeEqual,
} from 'node:crypto';
import { EmbeddedAnalyticsError, type DatasetAuthorizer, type EmbedSigningKeys } from 'n8n-core';
import { z } from 'zod';

const contract = 'contracts.bi.embed.jwt.v1';
const unavailable = () =>
	new EmbeddedAnalyticsError(503, 'R37_UNAVAILABLE', 'R37 analytics provider unavailable.');
const identifier = z
	.string()
	.min(1)
	.max(256)
	.refine((v) => !!v.trim() && ![...v].some((char) => char.charCodeAt(0) <= 31 || char.charCodeAt(0) === 127));
const Origin = z
	.string()
	.url()
	.max(2048)
	.refine((v) => {
		try {
			const u = new URL(v);
			return (
				u.protocol === 'https:' &&
				!u.username &&
				!u.password &&
				u.pathname === '/' &&
				!u.search &&
				!u.hash &&
				u.origin === v
			);
		} catch {
			return false;
		}
	});
const Widget = z.string().regex(/^[A-Za-z0-9_.-]{1,128}$/);
const Scope = z
	.object({
		tenantId: identifier,
		actorId: identifier,
		datasetId: identifier,
		dashboardName: identifier,
		widgetSlugs: z.array(Widget).min(1).max(25),
		origins: z.array(Origin).min(1).max(10),
	})
	.strict();
const Decision = z.object({ allowed: z.boolean() }).strict();
const Series = z
	.object({
		kind: z.literal('series'),
		points: z
			.array(z.object({ label: z.string().max(128), value: z.number().finite() }).strict())
			.max(250),
	})
	.strict();
const ResponseEnvelope = z
	.object({
		contract: z.literal(contract),
		requestDigest: z.string().regex(/^[a-f0-9]{64}$/),
		nonce: z.string().uuid(),
		issuedAtMs: z.number().int(),
		expiresAtMs: z.number().int(),
		decision: z.unknown(),
	})
	.strict();
type ScopeInput = z.input<typeof Scope>;
export type R37Series = z.infer<typeof Series>;
export const r37Digest = (bytes: string) =>
	createHash('sha256').update(bytes, 'utf8').digest('hex');
export function r37Signature(key: Buffer, domain: 'request' | 'response', body: string) {
	if (key.length !== 32) throw unavailable();
	return createHmac('sha256', key)
		.update('nrj8n-r37-' + domain + '-v1\0')
		.update(body, 'utf8')
		.digest('hex');
}
const verifySignature = (key: Buffer, body: string, sig: string | null) => {
	if (!sig || !/^[a-f0-9]{64}$/.test(sig)) return false;
	return timingSafeEqual(
		Buffer.from(sig, 'hex'),
		Buffer.from(r37Signature(key, 'response', body), 'hex'),
	);
};
async function boundedBody(response: Response) {
	if (!response.body) throw unavailable();
	const reader = response.body.getReader(),
		decoder = new TextDecoder('utf-8', { fatal: true });
	let size = 0,
		body = '';
	try {
		for (;;) {
			const part = await reader.read();
			if (part.done) break;
			size += part.value.byteLength;
			if (size > 128 * 1024) throw unavailable();
			body += decoder.decode(part.value, { stream: true });
		}
		return body + decoder.decode();
	} finally {
		await reader.cancel().catch(() => undefined);
		reader.releaseLock();
	}
}
export class SignedR37Client {
	private readonly origin: URL;
	constructor(
		base: string,
		private readonly key: Buffer,
		private readonly transport: typeof fetch = fetch,
		private readonly now: () => number = Date.now,
	) {
		this.origin = new URL(base);
		if (
			this.origin.protocol !== 'https:' ||
			this.origin.username ||
			this.origin.password ||
			this.origin.pathname !== '/' ||
			this.origin.search ||
			this.origin.hash ||
			key.length !== 32
		)
			throw unavailable();
	}
	private async call(
		operation: 'authorize' | 'render-widget' | 'refresh-dataset',
		scope: ScopeInput,
		widget?: string,
		refresh?: { grantId: string; grantVersion: number; idempotencyKey: string },
	) {
		const checked = Scope.parse(scope);
		if (
			new Set(checked.widgetSlugs).size !== checked.widgetSlugs.length ||
			new Set(checked.origins).size !== checked.origins.length
		)
			throw unavailable();
		if (operation === 'render-widget' && (!widget || !checked.widgetSlugs.includes(widget)))
			throw unavailable();
		if (
			operation === 'refresh-dataset' &&
			(!refresh ||
				!z.string().uuid().safeParse(refresh.grantId).success ||
				!Number.isSafeInteger(refresh.grantVersion) ||
				refresh.grantVersion < 1 ||
				!/^f23:[a-f0-9]{64}$/.test(refresh.idempotencyKey))
		)
			throw unavailable();
		const nonce = randomUUID(),
			issuedAtMs = this.now(),
			body = JSON.stringify({
				contract,
				operation,
				scope: checked,
				nonce,
				issuedAtMs,
				...(widget ? { widget } : {}),
				...(refresh ? { refresh } : {}),
			});
		const url = new URL('/v1/nrj8n/embed/' + operation, this.origin);
		try {
			const response = await this.transport(url, {
				method: 'POST',
				redirect: 'error',
				headers: {
					'content-type': 'application/json',
					'x-nrj8n-r37-signature': r37Signature(this.key, 'request', body),
				},
				body,
				signal: AbortSignal.timeout(5000),
			});
			if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
				throw unavailable();
			const raw = await boundedBody(response);
			if (!verifySignature(this.key, raw, response.headers.get('x-nrj8n-r37-signature')))
				throw unavailable();
			const envelope = ResponseEnvelope.parse(JSON.parse(raw)),
				now = this.now();
			if (
				envelope.nonce !== nonce ||
				envelope.requestDigest !== r37Digest(body) ||
				envelope.issuedAtMs < issuedAtMs - 1000 ||
				envelope.issuedAtMs > now + 1000 ||
				envelope.expiresAtMs <= now ||
				envelope.expiresAtMs <= envelope.issuedAtMs ||
				envelope.expiresAtMs - envelope.issuedAtMs > 30000
			)
				throw unavailable();
			return envelope.decision;
		} catch {
			throw unavailable();
		}
	}
	async authorize(scope: ScopeInput) {
		try {
			return Decision.parse(await this.call('authorize', scope)).allowed;
		} catch {
			throw unavailable();
		}
	}
	async refresh(
		scope: ScopeInput,
		refresh: { grantId: string; grantVersion: number; idempotencyKey: string },
	) {
		try {
			return z
				.object({ allowed: z.literal(true), receipt: z.string().min(1).max(256) })
				.strict()
				.parse(await this.call('refresh-dataset', scope, undefined, refresh)).receipt;
		} catch {
			throw unavailable();
		}
	}
	async render(scope: ScopeInput, widget: string) {
		const started = performance.now();
		try {
			const decision = z
				.object({ allowed: z.literal(true), series: Series })
				.strict()
				.parse(await this.call('render-widget', scope, widget));
			return {
				series: decision.series,
				gatewayLatencyMs: Math.max(0, Math.round(performance.now() - started)),
			};
		} catch {
			throw unavailable();
		}
	}
}
function pem(value: string) {
	if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value) || value.length > 20000) throw unavailable();
	return Buffer.from(value, 'base64').toString('utf8');
}
@Service()
export class Nrj8nR37Provider {
	get configured() {
		try {
			return !!this.optional();
		} catch {
			return false;
		}
	}
	optional():
		| { keys: EmbedSigningKeys; authorizeDataset: DatasetAuthorizer; client: SignedR37Client }
		| undefined {
		const base = process.env.NRJ8N_F23_R37_URL,
			secret = process.env.NRJ8N_F23_R37_HMAC_KEY,
			privatePem = process.env.NRJ8N_F23_RSA_PRIVATE_B64,
			publicPem = process.env.NRJ8N_F23_RSA_PUBLIC_B64,
			keyId = process.env.NRJ8N_F23_RSA_KID;
		if (!base && !secret && !privatePem && !publicPem && !keyId) return undefined;
		if (
			!base ||
			!secret ||
			!privatePem ||
			!publicPem ||
			!keyId ||
			!/^[a-f0-9]{64}$/.test(secret) ||
			!/^[A-Za-z0-9_.-]{1,128}$/.test(keyId)
		)
			throw unavailable();
		try {
			const privateKey = createPrivateKey(pem(privatePem)),
				publicKey = createPublicKey(pem(publicPem));
			const derived = createPublicKey(privateKey).export({ type: 'spki', format: 'der' }),
				provided = publicKey.export({ type: 'spki', format: 'der' });
			if (
				privateKey.asymmetricKeyType !== 'rsa' ||
				publicKey.asymmetricKeyType !== 'rsa' ||
				(privateKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048 ||
				!derived.equals(provided)
			)
				throw unavailable();
			const client = new SignedR37Client(base, Buffer.from(secret, 'hex'));
			return {
				keys: { privateKey, publicKey, keyId },
				client,
				authorizeDataset: async (p, datasetId, dashboardName, scope) =>
					await client.authorize({
						...p,
						datasetId,
						dashboardName,
						widgetSlugs: [...scope.widgetSlugs],
						origins: [...scope.origins],
					}),
			};
		} catch {
			throw unavailable();
		}
	}
}
