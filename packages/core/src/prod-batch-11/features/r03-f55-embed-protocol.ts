import {
	createHash,
	createPublicKey,
	randomBytes,
	randomUUID,
	sign,
	verify,
	type KeyObject,
} from 'node:crypto';
import { z } from 'zod';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Uuid = z.string().uuid(),
	Digest = z.string().regex(/^[a-f0-9]{64}$/),
	Time = z.number().int().nonnegative();
export const EMBED_AUDIENCE = 'nrj8n:embedded-ipaas:v1';
export const EmbedScope = z.enum([
	'workflow:read',
	'workflow:compile',
	'workflow:execute',
	'connection:read',
	'connection:authorize',
	'connection:revoke',
]);
export type EmbedScope = z.infer<typeof EmbedScope>;
export const HostApp = z.enum(['r26_twenty', 'r21_chatwoot', 'r22_formbricks', 'isv_custom']);
export const NativeOrigin = z
	.string()
	.max(512)
	.refine((v) => {
		try {
			const u = new URL(v);
			return u.protocol === 'https:' && u.origin === v && !u.username && !u.password;
		} catch {
			return false;
		}
	});
export const EmbedBinding = z
	.object({
		tenantId: Ref,
		workspaceId: Ref,
		customerId: Ref,
		actorId: Ref,
		hostApp: HostApp,
		registrationId: Uuid,
		origin: NativeOrigin,
		scopes: z
			.array(EmbedScope)
			.min(1)
			.max(6)
			.refine((x) => new Set(x).size === x.length),
	})
	.strict();
export type EmbedBinding = z.infer<typeof EmbedBinding>;
const Header = z.object({ alg: z.literal('EdDSA'), typ: z.literal('JWT'), kid: Digest }).strict();
const Claims = EmbedBinding.extend({
	iss: Ref,
	aud: z.literal(EMBED_AUDIENCE),
	sub: Ref,
	jti: Uuid,
	iat: Time,
	nbf: Time,
	exp: Time,
}).strict();
export type EmbedClaims = z.infer<typeof Claims>;
export class EmbedProtocolError extends Error {
	constructor(
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'EmbedProtocolError';
	}
}
const invalid = () =>
	new EmbedProtocolError(
		'EMBED_TOKEN_INVALID',
		'Embedded access token is invalid, expired, or scoped to another customer.',
	);
export const embedSha256 = (v: Buffer | string) => createHash('sha256').update(v).digest('hex');
export function embedKeyId(key: KeyObject) {
	const publicKey = key.type === 'private' ? createPublicKey(key) : key;
	if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519') throw invalid();
	return embedSha256(publicKey.export({ type: 'spki', format: 'der' }));
}
const encode = (v: unknown) => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url');
function decode(v: string) {
	if (!/^[A-Za-z0-9_-]+$/.test(v) || v.length > 8192) throw invalid();
	const bytes = Buffer.from(v, 'base64url');
	if (bytes.toString('base64url') !== v) throw invalid();
	return bytes;
}
export function issueEmbedJwt(
	binding: EmbedBinding,
	issuer: string,
	privateKey: KeyObject,
	lifetimeSeconds = 300,
	nowSeconds = Math.floor(Date.now() / 1000),
) {
	if (
		privateKey.type !== 'private' ||
		privateKey.asymmetricKeyType !== 'ed25519' ||
		!Number.isSafeInteger(lifetimeSeconds) ||
		lifetimeSeconds < 30 ||
		lifetimeSeconds > 300
	)
		throw invalid();
	const scope = EmbedBinding.parse(binding),
		claims = Claims.parse({
			...scope,
			scopes: [...scope.scopes].sort(),
			iss: issuer,
			aud: EMBED_AUDIENCE,
			sub: scope.actorId,
			jti: randomUUID(),
			iat: nowSeconds,
			nbf: nowSeconds,
			exp: nowSeconds + lifetimeSeconds,
		});
	const unsigned =
		encode({ alg: 'EdDSA', typ: 'JWT', kid: embedKeyId(privateKey) }) + '.' + encode(claims);
	return {
		token:
			unsigned + '.' + sign(null, Buffer.from(unsigned, 'utf8'), privateKey).toString('base64url'),
		claims,
	};
}
export function verifyEmbedJwtSignature(
	token: string,
	issuer: string,
	keyFor: (kid: string) => KeyObject | undefined,
	nowSeconds = Math.floor(Date.now() / 1000),
): EmbedClaims {
	try {
		if (token.length > 10000 || !Number.isSafeInteger(nowSeconds)) throw invalid();
		const parts = token.split('.');
		if (parts.length !== 3) throw invalid();
		const [h, p, s] = parts,
			header = Header.parse(
				JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decode(h))) as unknown,
			),
			signature = decode(s),
			key = keyFor(header.kid);
		if (
			!key ||
			key.type !== 'public' ||
			embedKeyId(key) !== header.kid ||
			signature.length !== 64 ||
			!verify(null, Buffer.from(h + '.' + p, 'utf8'), key, signature)
		)
			throw invalid();
		const c = Claims.parse(
			JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decode(p))) as unknown,
		);
		if (
			c.iss !== issuer ||
			c.sub !== c.actorId ||
			c.iat !== c.nbf ||
			c.iat > nowSeconds + 5 ||
			c.nbf > nowSeconds + 5 ||
			c.exp <= nowSeconds ||
			c.exp - c.iat < 30 ||
			c.exp - c.iat > 300
		)
			throw invalid();
		// Caller must additionally check current registration, grants and jti revocation
		// in the same scoped database transaction; signed claims are not sufficient.
		return c;
	} catch {
		throw invalid();
	}
}
export function verifyEmbedJwt(
	token: string,
	expected: Omit<EmbedBinding, 'actorId' | 'scopes'> & {
		actorId: string;
		requiredScope: EmbedScope;
		issuer: string;
	},
	keyFor: (kid: string) => KeyObject | undefined,
	nowSeconds = Math.floor(Date.now() / 1000),
): EmbedClaims {
	const c = verifyEmbedJwtSignature(token, expected.issuer, keyFor, nowSeconds);
	if (
		c.actorId !== expected.actorId ||
		c.tenantId !== expected.tenantId ||
		c.workspaceId !== expected.workspaceId ||
		c.customerId !== expected.customerId ||
		c.hostApp !== expected.hostApp ||
		c.registrationId !== expected.registrationId ||
		c.origin !== expected.origin ||
		!c.scopes.includes(expected.requiredScope)
	)
		throw invalid();
	return c;
}
export function oauthProofKey() {
	const state = randomBytes(32).toString('base64url'),
		verifier = randomBytes(48).toString('base64url'),
		challenge = createHash('sha256').update(verifier, 'utf8').digest('base64url');
	return {
		state,
		stateDigest: embedSha256(state),
		verifier,
		challenge,
		challengeMethod: 'S256' as const,
	};
}
export const EmbeddedDag = z
	.object({
		nodes: z
			.array(
				z
					.object({
						id: Ref,
						type: Ref,
						parameters: z.record(z.string(), z.unknown()),
						connectionRef: Uuid.optional(),
					})
					.strict(),
			)
			.min(1)
			.max(64),
		edges: z.array(z.object({ from: Ref, to: Ref }).strict()).max(256),
	})
	.strict();
export type EmbeddedDag = z.infer<typeof EmbeddedDag>;
/** Validate the SDK input before passing it to the actual F01 compiler. This is
 * a bounded transport contract, not a second execution engine. */
export function validateEmbedDag(raw: unknown) {
	const dag = EmbeddedDag.parse(raw),
		ids = new Set(dag.nodes.map((n) => n.id));
	if (ids.size !== dag.nodes.length)
		throw new EmbedProtocolError('EMBED_DAG_INVALID', 'Duplicate workflow node.');
	const seen = new Set<string>(),
		degree = new Map(dag.nodes.map((n) => [n.id, 0])),
		edges = new Map(dag.nodes.map((n) => [n.id, [] as string[]]));
	for (const edge of dag.edges) {
		const k = JSON.stringify([edge.from, edge.to]);
		if (!ids.has(edge.from) || !ids.has(edge.to) || edge.from === edge.to || seen.has(k))
			throw new EmbedProtocolError(
				'EMBED_DAG_INVALID',
				'Unknown, self-referential, or duplicate edge.',
			);
		seen.add(k);
		edges.get(edge.from)?.push(edge.to);
		degree.set(edge.to, (degree.get(edge.to) ?? 0) + 1);
	}
	const ready = [...degree].filter(([, d]) => d === 0).map(([id]) => id),
		order: string[] = [];
	while (ready.length) {
		ready.sort();
		const n = ready.shift();
		if (n === undefined) break;
		order.push(n);
		for (const next of edges.get(n) ?? []) {
			const d = (degree.get(next) ?? 0) - 1;
			degree.set(next, d);
			if (d === 0) ready.push(next);
		}
	}
	if (order.length !== ids.size)
		throw new EmbedProtocolError('EMBED_DAG_INVALID', 'Workflow contains a cycle.');
	// Reject arbitrary secrets or non-JSON values separately at the native compiler
	// and DLP gate. A connectionRef is merely a reference, never a raw OAuth token.
	return { dag, order };
}
