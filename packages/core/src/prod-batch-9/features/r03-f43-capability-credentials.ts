import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
import {
	type Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	CAPABILITY_AUDIENCE,
	MAX_CAPABILITY_TTL_SECONDS,
	allowedCapabilityAction,
	capabilityHash,
	tokenDigest,
	sameTokenDigest,
	parseStepCapabilityToken,
	signStepCapabilityToken,
	verifyStepCapabilityToken,
	type CapabilityClaims,
	type CapabilityContext,
} from './r03-f43-capability-token';
export const CAPABILITY_CREDENTIALS_EVENT_TYPE =
	'com.kestrel.r03.zero_trust_per_step_capability_scoped_credentials.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Hex = z.string().regex(/^[a-f0-9]{64}$/),
	Action = z.string().refine(allowedCapabilityAction);
const Context = z
	.object({
		workflowId: Ref,
		executionId: Ref,
		stepId: Ref,
		nodeId: Ref,
		credentialRef: Ref,
		action: Action,
		inputDigest: Hex,
	})
	.strict();
export const CreateCapabilityGrantSchema = Context.extend({
	ttlSeconds: z.number().int().min(1).max(MAX_CAPABILITY_TTL_SECONDS).default(120),
}).strict();
export const UpdateCapabilityGrantSchema = z
	.object({ version: z.number().int().positive(), grantStatus: z.literal('revoked') })
	.strict();
export const ConsumeCapabilityGrantSchema = Context.extend({
	token: z.string().min(1).max(8192),
}).strict();
export type CreateCapabilityGrantInput = z.input<typeof CreateCapabilityGrantSchema>;
export type UpdateCapabilityGrantInput = z.infer<typeof UpdateCapabilityGrantSchema>;
type Principal = { tenantId: string; actorId: string };
type Entitlement = CapabilityContext & {
	vaultKeyId: string;
	policyRevision: string;
	allowed: boolean;
};
type SigningKey = { keyId: string; privateKey: KeyObject; publicKey: KeyObject };
export type CapabilityAuthority = {
	/** Actual R22 policy must derive node/action entitlement from authenticated
	 * execution ownership, never from prompt or caller-provided scopes. */
	resolveEntitlement(
		p: Principal,
		context: CapabilityContext,
		phase: 'issue' | 'consume',
	): Promise<Entitlement | null>;
	/** Verify F07/R08 vault binding and action limit; never issue workspace-wide OAuth secrets. */
	verifyBroker(p: Principal, entitlement: Entitlement): Promise<boolean>;
	authorizeGrant(
		p: Principal,
		claims: CapabilityClaims,
		action: 'read' | 'revoke',
	): Promise<boolean>;
	activeSigner(p: Principal): Promise<SigningKey | null>;
	resolveSigningKey(p: Principal, keyId: string): Promise<SigningKey | null>;
	resolvePublicKey(p: Principal, keyId: string): Promise<KeyObject | null>;
};
type Row = Record<string, unknown> & {
	id: string;
	tenant_id: string;
	claims_json: CapabilityClaims;
	token_digest: string;
	status: 'active' | 'consumed' | 'revoked';
	version: number;
	consumed_at_ms: string | number | null;
};
export type CapabilityGrantPayload = { claims: CapabilityClaims; grantStatus: Row['status'] };
export class CapabilityCredentialError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CapabilityCredentialError';
	}
}
const fail = (code: string, message: string, status = 409) =>
	new CapabilityCredentialError(status, code, message);
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_step_capability_tokens_f43');
const scope = (p: Principal) => {
	Ref.parse(p.tenantId);
	Ref.parse(p.actorId);
};
async function clock(db: SqlQueryExecutor) {
	const r = await db.query<{ ms: string | number }>(
		'SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS ms',
	);
	const ms = Number(r.rows[0]?.ms);
	if (!Number.isSafeInteger(ms)) throw Error('Database clock unavailable.');
	return ms;
}
async function read(db: SqlQueryExecutor, p: Principal, id: string, lock = false) {
	return (
		(
			await db.query<Row>(
				`SELECT * FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
				[p.tenantId, id],
			)
		).rows[0] ?? null
	);
}
function context(p: Principal, input: z.infer<typeof Context>): CapabilityContext {
	return {
		tenantId: p.tenantId,
		actorId: p.actorId,
		workflowId: input.workflowId,
		executionId: input.executionId,
		stepId: input.stepId,
		nodeId: input.nodeId,
		credentialRef: input.credentialRef,
		action: input.action,
		inputDigest: input.inputDigest,
	};
}
function entitlementMatches(c: CapabilityContext, e: Entitlement | null): e is Entitlement {
	return (
		!!e &&
		Object.is(e.allowed, true) &&
		Object.entries(c).every(([k, v]) => e[k as keyof CapabilityContext] === v) &&
		Ref.safeParse(e.vaultKeyId).success &&
		Ref.safeParse(e.policyRevision).success
	);
}
async function liveEntitlement(
	a: CapabilityAuthority,
	p: Principal,
	c: CapabilityContext,
	phase: 'issue' | 'consume',
) {
	scope(p);
	const e = await a.resolveEntitlement(p, c, phase);
	if (!entitlementMatches(c, e) || !(await a.verifyBroker(p, e)))
		throw fail(
			'CAPABILITY_ENTITLEMENT_DENIED',
			'R22 or credential broker did not grant this exact node action.',
			403,
		);
	return e;
}
function dto(row: Row, now: number) {
	const c = row.claims_json;
	return {
		id: row.id,
		workflowId: c.workflowId,
		executionId: c.executionId,
		stepId: c.stepId,
		nodeId: c.nodeId,
		credentialRef: c.credentialRef,
		action: c.action,
		issuedAtMs: c.issuedAtMs,
		expiresAtMs: c.expiresAtMs,
		grantStatus: row.status === 'active' && now >= c.expiresAtMs ? 'expired' : row.status,
		version: row.version,
	};
}
function validateKey(key: SigningKey | null): key is SigningKey {
	return (
		!!key &&
		Ref.safeParse(key.keyId).success &&
		key.privateKey.type === 'private' &&
		key.privateKey.asymmetricKeyType === 'ed25519' &&
		key.publicKey.type === 'public' &&
		key.publicKey.asymmetricKeyType === 'ed25519'
	);
}
export class CapabilityCredentialService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: CapabilityAuthority,
	) {}
	async create(p: Principal, key: string, raw: CreateCapabilityGrantInput) {
		const input = CreateCapabilityGrantSchema.parse(raw),
			c = context(p, input),
			entitlement = await liveEntitlement(this.authority, p, c, 'issue');
		const id = capabilityHash(['f43-grant', p.tenantId, p.actorId, key]),
			prior = await read(this.db, p, id);
		const signer = prior
			? await this.authority.resolveSigningKey(p, prior.claims_json.signerKeyId)
			: await this.authority.activeSigner(p);
		if (!validateKey(signer))
			throw fail('CAPABILITY_SIGNER_UNAVAILABLE', 'Tenant capability signer unavailable.', 503);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f43.issue',
				idempotencyKey: key,
				request: {
					...c,
					ttlSeconds: input.ttlSeconds,
					vaultKeyId: entitlement.vaultKeyId,
					policyRevision: entitlement.policyRevision,
				},
			},
			async (db) => {
				const existing = await read(db, p, id, true);
				if (existing) {
					if (existing.claims_json.actorId !== p.actorId)
						throw fail('CAPABILITY_FORBIDDEN', 'Grant belongs to another actor.', 403);
					return { id };
				}
				const issuedAtMs = await clock(db),
					claims: CapabilityClaims = {
						...c,
						audience: CAPABILITY_AUDIENCE,
						version: 1,
						jti: id,
						issuedAtMs,
						expiresAtMs: issuedAtMs + input.ttlSeconds * 1000,
						vaultKeyId: entitlement.vaultKeyId,
						policyRevision: entitlement.policyRevision,
						signerKeyId: signer.keyId,
					};
				const token = signStepCapabilityToken(claims, signer.privateKey);
				verifyStepCapabilityToken(token, c, issuedAtMs, signer.publicKey);
				await db.query(
					`INSERT INTO ${table(db)}(id,tenant_id,claims_json,token_digest,issued_at_ms,expires_at_ms,status) VALUES($1,$2,$3::jsonb,$4,$5,$6,'active')`,
					[
						id,
						p.tenantId,
						JSON.stringify(claims),
						tokenDigest(token),
						claims.issuedAtMs,
						claims.expiresAtMs,
					],
				);
				return { id }; // never persist bearer in idempotency results
			},
		);
		const row = await read(this.db, p, id),
			now = await clock(this.db);
		if (!row || row.status !== 'active' || now >= row.claims_json.expiresAtMs)
			throw fail('CAPABILITY_INACTIVE', 'Capability expired, revoked or consumed.');
		const currentSigner =
			row.claims_json.signerKeyId === signer.keyId
				? signer
				: await this.authority.resolveSigningKey(p, row.claims_json.signerKeyId);
		if (!validateKey(currentSigner))
			throw fail('CAPABILITY_SIGNER_UNAVAILABLE', 'Historical signer unavailable.', 503);
		const token = signStepCapabilityToken(row.claims_json, currentSigner.privateKey);
		if (!sameTokenDigest(tokenDigest(token), row.token_digest))
			throw fail('CAPABILITY_TOKEN_CHANGED', 'Signed grant digest mismatch.');
		verifyStepCapabilityToken(token, c, now, currentSigner.publicKey);
		return { record: dto(row, now), token }; // only deliver to authenticated issuer; never log
	}
	async getById(p: Principal, id: string) {
		Hex.parse(id);
		scope(p);
		const row = await read(this.db, p, id);
		if (!row) return null;
		if (!(await this.authority.authorizeGrant(p, row.claims_json, 'read')))
			throw fail('CAPABILITY_FORBIDDEN', 'Grant access denied.', 403);
		return dto(row, await clock(this.db));
	}
	async update(p: Principal, id: string, key: string, raw: UpdateCapabilityGrantInput) {
		Hex.parse(id);
		scope(p);
		const input = UpdateCapabilityGrantSchema.parse(raw),
			row = await read(this.db, p, id);
		if (!row || !(await this.authority.authorizeGrant(p, row.claims_json, 'revoke')))
			throw fail('CAPABILITY_FORBIDDEN', 'Grant access denied.', 403);
		await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f43.revoke',
				idempotencyKey: key,
				request: { id, ...input },
			},
			async (db) => {
				const result = await db.query(
					`UPDATE ${table(db)} SET status='revoked',version=version+1 WHERE tenant_id=$1 AND id=$2 AND version=$3 AND status='active' RETURNING id`,
					[p.tenantId, id, input.version],
				);
				if (result.rowCount !== 1)
					throw fail('CAPABILITY_VERSION_CONFLICT', 'Grant no longer active or version changed.');
				return { id };
			},
		);
		return await this.getById(p, id);
	}
	/** Per-node capability gate. Consume once under DB lock, with live R22 and
	 * broker verification. Returned data is an opaque action permit, never an
	 * OAuth secret. Native provider must enforce this permit and F41 idempotency
	 * when executing the exact node action. */
	async consume(p: Principal, key: string, raw: z.input<typeof ConsumeCapabilityGrantSchema>) {
		const input = ConsumeCapabilityGrantSchema.parse(raw),
			c = context(p, input);
		scope(p);
		let parsed: ReturnType<typeof parseStepCapabilityToken>;
		try {
			parsed = parseStepCapabilityToken(input.token);
		} catch {
			throw fail('CAPABILITY_INVALID', 'Invalid capability.', 403);
		}
		if (parsed.claims.tenantId !== p.tenantId || parsed.claims.actorId !== p.actorId)
			throw fail('CAPABILITY_SCOPE_DENIED', 'Capability not owned by actor.', 403);
		const pub = await this.authority.resolvePublicKey(p, parsed.claims.signerKeyId);
		if (!pub) throw fail('CAPABILITY_SIGNER_UNAVAILABLE', 'Trusted signer unavailable.', 503);
		let claims: CapabilityClaims;
		try {
			claims = verifyStepCapabilityToken(input.token, c, await clock(this.db), pub);
		} catch {
			throw fail('CAPABILITY_SCOPE_DENIED', 'Node action, scope, time or signature denied.', 403);
		}
		const entitlement = await liveEntitlement(this.authority, p, c, 'consume');
		if (
			entitlement.vaultKeyId !== claims.vaultKeyId ||
			entitlement.policyRevision !== claims.policyRevision
		)
			throw fail('CAPABILITY_POLICY_CHANGED', 'Credential or policy revision changed.', 403);
		const digest = tokenDigest(input.token);
		const result = await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f43.consume',
				idempotencyKey: key,
				request: { ...c, jti: claims.jti, tokenDigest: digest },
			},
			async (db) => {
				const row = await read(db, p, claims.jti, true);
				if (
					!row ||
					row.status !== 'active' ||
					!sameTokenDigest(row.token_digest, digest) ||
					capabilityHash(row.claims_json) !== capabilityHash(claims)
				)
					throw fail('CAPABILITY_INACTIVE', 'Capability unavailable, revoked or consumed.', 403);
				const now = await clock(db);
				if (now >= claims.expiresAtMs || now < claims.issuedAtMs)
					throw fail('CAPABILITY_EXPIRED', 'Capability expired.', 403);
				const saved = await db.query(
					`UPDATE ${table(db)} SET status='consumed',consumed_at_ms=$3,version=version+1 WHERE tenant_id=$1 AND id=$2 AND status='active' AND expires_at_ms>$3 RETURNING id`,
					[p.tenantId, claims.jti, now],
				);
				if (saved.rowCount !== 1)
					throw fail('CAPABILITY_INACTIVE', 'Capability no longer available.', 403);
				const permitId = capabilityHash(['f43-permit', claims.jti, c.inputDigest]);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId: p.tenantId,
					eventKey: permitId,
					topic: 'nrj8n.capability.consumed',
					payload: {
						id: claims.jti,
						permitId,
						workflowId: c.workflowId,
						executionId: c.executionId,
						stepId: c.stepId,
						action: c.action,
						policyRevision: claims.policyRevision,
					},
				});
				return {
					permitId,
					action: c.action,
					stepId: c.stepId,
					inputDigest: c.inputDigest,
					expiresAtMs: claims.expiresAtMs,
				};
			},
		);
		if (result.deduplicated)
			throw fail('CAPABILITY_INACTIVE', 'This one-time permit has already been delivered.', 403);
		return { authorized: true, ...result.result };
	}
}
export { signStepCapabilityToken, verifyStepCapabilityToken };
