import {
	createHash,
	createPrivateKey,
	createPublicKey,
	randomUUID,
	sign,
	verify,
} from 'node:crypto';
import type { ZkVaultAction, ZkVaultAuthority, ZkVaultPrincipal } from 'n8n-core';
import { z } from 'zod';

const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/);
const Secret = z.string().regex(/^NRJ8N_F18_SECRET_[A-Z0-9_]{1,100}$/);
const Origin = z
	.string()
	.url()
	.refine((v) => {
		try {
			const u = new URL(v);
			return (
				u.protocol === 'https:' &&
				!u.username &&
				!u.password &&
				u.pathname === '/' &&
				!u.search &&
				!u.hash
			);
		} catch {
			return false;
		}
	});
export const R08VaultBindingSchema = z
	.object({
		tenantId: Ref,
		origin: Origin,
		requestKeyId: Ref,
		requestKeyEnv: Secret,
		providerKeyId: Ref,
		providerPublicKeyPem: z.string().min(32).max(512),
		policyRevision: Ref,
		tokenEnv: Secret.optional(),
	})
	.strict();
export type R08VaultBinding = z.infer<typeof R08VaultBindingSchema>;
const Action = z.enum(['create', 'read', 'write', 'revoke']);
const Request = z
	.object({
		schemaVersion: z.literal(1),
		contract: z.literal('contracts.auth.rebac.grpc.v1'),
		tenantId: Ref,
		actorId: Ref,
		vaultId: z.string().uuid(),
		action: Action,
		nonce: z.string().uuid(),
		issuedAtMs: z.number().int().positive(),
		expiresAtMs: z.number().int().positive(),
		keyId: Ref,
		policyRevision: Ref,
	})
	.strict();
const Decision = z
	.object({
		schemaVersion: z.literal(1),
		contract: z.literal('contracts.auth.rebac.grpc.v1'),
		tenantId: Ref,
		actorId: Ref,
		vaultId: z.string().uuid(),
		action: Action,
		nonce: z.string().uuid(),
		requestDigest: z.string().regex(/^[a-f0-9]{64}$/),
		policyRevision: Ref,
		relationshipRevision: Ref,
		decisionId: Ref,
		allowed: z.boolean(),
		issuedAtMs: z.number().int().positive(),
		expiresAtMs: z.number().int().positive(),
		keyId: Ref,
	})
	.strict();
const Envelope = z
	.object({ decision: Decision, signature: z.string().regex(/^[a-f0-9]{128}$/) })
	.strict();
export type R08VaultRequest = z.infer<typeof Request>;
export type R08VaultDecision = z.infer<typeof Decision>;
export const r08RequestBytes = (v: R08VaultRequest) =>
	Buffer.from(
		JSON.stringify([
			'nrj8n-f18-r08-request-v1',
			v.schemaVersion,
			v.contract,
			v.tenantId,
			v.actorId,
			v.vaultId,
			v.action,
			v.nonce,
			v.issuedAtMs,
			v.expiresAtMs,
			v.keyId,
			v.policyRevision,
		]),
		'utf8',
	);
export const r08DecisionBytes = (v: R08VaultDecision) =>
	Buffer.from(
		JSON.stringify([
			'nrj8n-f18-r08-decision-v1',
			v.schemaVersion,
			v.contract,
			v.tenantId,
			v.actorId,
			v.vaultId,
			v.action,
			v.nonce,
			v.requestDigest,
			v.policyRevision,
			v.relationshipRevision,
			v.decisionId,
			v.allowed,
			v.issuedAtMs,
			v.expiresAtMs,
			v.keyId,
		]),
		'utf8',
	);
export const r08RequestDigest = (v: R08VaultRequest) =>
	createHash('sha256').update(r08RequestBytes(v)).digest('hex');
const invalid = () => new Error('R08 authorization unavailable or invalid.');
async function bounded(response: Response) {
	const length = response.headers.get('content-length');
	if (length !== null && (!/^\d+$/.test(length) || Number(length) > 16384)) {
		await response.body?.cancel();
		throw invalid();
	}
	if (!response.body) throw invalid();
	const reader = response.body.getReader();
	const chunks: Buffer[] = [];
	let total = 0;
	try {
		while (true) {
			const next = await reader.read();
			if (next.done) break;
			total += next.value.byteLength;
			if (total > 16384) {
				await reader.cancel();
				throw invalid();
			}
			chunks.push(Buffer.from(next.value));
		}
	} finally {
		reader.releaseLock();
	}
	return JSON.parse(
		new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, total)),
	) as unknown;
}
/** Explicit HTTPS bridge to the R08 OWN-19 relationship service. Both sides sign
 * exact scope; a denied, forged, stale or unavailable decision cannot authorize. */
export class R08VaultAuthority implements ZkVaultAuthority {
	constructor(
		private readonly binding: R08VaultBinding,
		private readonly env: (key: string) => string | undefined = (key) => process.env[key],
		private readonly transport: typeof fetch = async (input, init) => await fetch(input, init),
		private readonly clock: () => number = Date.now,
	) {}
	async authorize(p: ZkVaultPrincipal, vaultId: string, action: ZkVaultAction): Promise<boolean> {
		if (p.tenantId !== this.binding.tenantId) return false;
		const pem = this.env(this.binding.requestKeyEnv);
		if (!pem || pem.length > 8192) throw invalid();
		const privateKey = createPrivateKey(pem),
			publicKey = createPublicKey(this.binding.providerPublicKeyPem);
		if (privateKey.asymmetricKeyType !== 'ed25519' || publicKey.asymmetricKeyType !== 'ed25519')
			throw invalid();
		const now = this.clock(),
			request = Request.parse({
				schemaVersion: 1,
				contract: 'contracts.auth.rebac.grpc.v1',
				tenantId: p.tenantId,
				actorId: p.actorId,
				vaultId,
				action,
				nonce: randomUUID(),
				issuedAtMs: now,
				expiresAtMs: now + 5000,
				keyId: this.binding.requestKeyId,
				policyRevision: this.binding.policyRevision,
			});
		const headers: Record<string, string> = {
			'content-type': 'application/json',
			accept: 'application/json',
		};
		if (this.binding.tokenEnv) {
			const token = this.env(this.binding.tokenEnv);
			if (!token || token.length > 8192 || /[\r\n]/.test(token)) throw invalid();
			headers.authorization = 'Bearer ' + token;
		}
		const response = await this.transport(
			new URL('/v1/contracts/auth/rebac/vault-check', this.binding.origin),
			{
				method: 'POST',
				headers,
				body: JSON.stringify({
					request,
					signature: sign(null, r08RequestBytes(request), privateKey).toString('hex'),
				}),
				redirect: 'error',
				signal: AbortSignal.timeout(2500),
			},
		);
		if (!response.ok) {
			await response.body?.cancel();
			throw invalid();
		}
		const envelope = Envelope.parse(await bounded(response)),
			d = envelope.decision,
			checkedAt = this.clock();
		if (
			d.tenantId !== request.tenantId ||
			d.actorId !== request.actorId ||
			d.vaultId !== request.vaultId ||
			d.action !== request.action ||
			d.nonce !== request.nonce ||
			d.requestDigest !== r08RequestDigest(request) ||
			d.policyRevision !== request.policyRevision ||
			d.keyId !== this.binding.providerKeyId ||
			d.issuedAtMs < request.issuedAtMs - 250 ||
			d.issuedAtMs > checkedAt + 250 ||
			d.expiresAtMs <= checkedAt ||
			d.expiresAtMs <= d.issuedAtMs ||
			d.expiresAtMs > request.expiresAtMs ||
			checkedAt > request.expiresAtMs ||
			!verify(null, r08DecisionBytes(d), publicKey, Buffer.from(envelope.signature, 'hex'))
		)
			throw invalid();
		return d.allowed;
	}
}
