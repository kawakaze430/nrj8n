import {
	createCipheriv,
	createDecipheriv,
	randomBytes,
	randomUUID,
	type KeyObject,
} from 'node:crypto';
import { z } from 'zod';
import {
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	qualifyNrj8nTable,
	PostgresUsageLedgerRepository,
	PostgresTenantRateLimiter,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { buildCloudEventEnvelope } from '../../prod-batch-1/shared/resilience-and-crypto';
import {
	EmbedBinding,
	EmbedScope,
	HostApp,
	NativeOrigin,
	issueEmbedJwt,
	verifyEmbedJwtSignature,
	oauthProofKey,
	validateEmbedDag,
	embedSha256,
	type EmbedClaims,
	type EmbeddedDag,
	type EmbedScope as Scope,
} from './r03-f55-embed-protocol';
export const EMBEDDED_IPAAS_EVENT_TYPE = 'com.kestrel.r03.embedded_white_label_ipaas_sdk.v1';
const Ref = z.string().regex(/^[A-Za-z0-9_.:/-]{1,160}$/),
	Id = z.string().uuid(),
	Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Key = z.string().min(1).max(255);
const DispatchTopic = 'nrj8n.f55.dispatch',
	RevokeTopic = 'nrj8n.f55.revoke';
const Json = (v: unknown) => JSON.parse(canonicalNrj8nJson(v)) as Nrj8nJson;
const digest = (v: unknown) => embedSha256(canonicalNrj8nJson(v));
type Principal = { tenantId: string; actorId: string };
export const CreateEmbeddedIpaasSchema = z
	.object({ workspaceId: Ref, customerId: Ref, hostApp: HostApp, profileRef: Ref })
	.strict();
export const IssueEmbedSessionSchema = z
	.object({
		actorId: Ref,
		origin: NativeOrigin,
		scopes: z
			.array(EmbedScope)
			.min(1)
			.max(6)
			.refine((x) => new Set(x).size === x.length),
	})
	.strict();
export const UpdateEmbeddedIpaasSchema = z
	.object({
		version: z.number().int().positive(),
		status: z.enum(['active', 'suspended', 'revoked']),
	})
	.strict();
export const BeginEmbedOAuthSchema = z.object({ providerRef: Ref }).strict();
export const FinishEmbedOAuthSchema = z
	.object({ state: z.string().regex(/^[A-Za-z0-9_-]{43}$/), code: z.string().min(1).max(4096) })
	.strict();
export type EmbedRegistration = {
	tenantId: string;
	registrationId: string;
	workspaceId: string;
	customerId: string;
	hostApp: z.infer<typeof HostApp>;
	profileRef: string;
	brandName: string;
	allowedOrigins: string[];
	allowedScopes: Scope[];
	monthlyQuota: number;
};
export type EmbedProfile = Omit<EmbedRegistration, 'registrationId'>;
export type EmbedOAuthProvider = {
	providerRef: string;
	authorizationUrl: string;
	clientId: string;
	redirectUri: string;
	scopes: string[];
	pkceRequired: true;
};
export type EmbedConnectionReceipt = {
	credentialRef: string;
	accountRef: string;
	providerRef: string;
	operationRef: string;
};
export type EmbedCompileReceipt = {
	compileId: string;
	compilerDigest: string;
	dagDigest: string;
	cost: number;
	expiresAtMs: number;
};
export type EmbedDispatchReceipt = {
	executionId: string;
	compileId: string;
	compilerDigest: string;
	operationRef: string;
	status: 'accepted';
};
export interface EmbedAuthority {
	resolveProfile(
		p: Principal,
		input: z.infer<typeof CreateEmbeddedIpaasSchema>,
	): Promise<EmbedProfile | null>;
	admin(p: Principal, r: EmbedRegistration): Promise<boolean>;
	allowActor(
		r: EmbedRegistration,
		actorId: string,
		origin: string,
		scopes: Scope[],
	): Promise<boolean>;
	oauthProvider(
		r: EmbedRegistration,
		actorId: string,
		providerRef: string,
	): Promise<EmbedOAuthProvider | null>;
	exchangeOAuth(
		r: EmbedRegistration,
		actorId: string,
		provider: EmbedOAuthProvider,
		input: { operationRef: string; code: string; verifier: string },
	): Promise<EmbedConnectionReceipt>;
	lookupOAuth(
		r: EmbedRegistration,
		actorId: string,
		providerRef: string,
		operationRef: string,
	): Promise<EmbedConnectionReceipt | null>;
	compile(
		r: EmbedRegistration,
		actorId: string,
		input: {
			operationRef: string;
			dag: EmbeddedDag;
			dagDigest: string;
			connections: Array<{ connectionId: string; credentialRef: string }>;
		},
	): Promise<EmbedCompileReceipt>;
	dispatch(
		r: EmbedRegistration,
		actorId: string,
		request: { operationRef: string; compileId: string; compilerDigest: string; cost: number },
	): Promise<EmbedDispatchReceipt>;
	revokeCredential(
		r: EmbedRegistration,
		actorId: string,
		credentialRef: string,
		operationRef: string,
	): Promise<boolean>;
	worker(p: Principal, r: EmbedRegistration): Promise<boolean>;
}
export class EmbeddedIpaasError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'EmbeddedIpaasError';
	}
}
const denied = () =>
	new EmbeddedIpaasError(
		403,
		'EMBED_SCOPE_DENIED',
		'Embedded registration, session or credential access denied.',
	);
const conflict = () =>
	new EmbeddedIpaasError(
		409,
		'EMBED_STATE_CONFLICT',
		'Embedded state, version or native receipt changed.',
	);
const unavailable = () =>
	new EmbeddedIpaasError(
		503,
		'EMBED_NATIVE_UNAVAILABLE',
		'Native OAuth vault or compiler authority unavailable.',
	);
const quotaExceeded = () =>
	new EmbeddedIpaasError(
		429,
		'EMBED_QUOTA_EXCEEDED',
		'Customer monthly execution quota exhausted.',
	);
type RegistrationRow = {
	tenant_id: string;
	id: string;
	workspace_id: string;
	customer_id: string;
	host_app: EmbedRegistration['hostApp'];
	profile_ref: string;
	brand_name: string;
	allowed_origins: string[];
	allowed_scopes: Scope[];
	monthly_quota: string | number;
	status: 'active' | 'suspended' | 'revoked';
	version: number;
};
type SessionRow = {
	actor_id: string;
	origin: string;
	scope_digest: string;
	expires_at: Date;
	revoked_at: Date | null;
};
type OAuthRow = {
	id: string;
	actor_id: string;
	session_jti: string;
	provider_ref: string;
	origin: string;
	state_digest: string;
	pkce_verifier_sealed: string;
	status: 'pending' | 'exchanging' | 'connected' | 'failed';
	lease_id: string | null;
	connection_id: string | null;
	expires_at: Date;
	version: number;
};
type ConnectionRow = {
	id: string;
	provider_ref: string;
	credential_ref: string;
	account_ref: string;
	status: 'active' | 'revoked';
	version: number;
};
type InvocationRow = {
	id: string;
	actor_id: string;
	session_jti: string;
	operation_ref: string;
	compile_id: string;
	connections_json: Array<{ connectionId: string; credentialRef: string }>;
	compiler_digest: string;
	cost: string | number;
	status: 'queued' | 'accepted' | 'failed';
	version: number;
	receipt_json: EmbedDispatchReceipt | null;
};
const registration = (r: RegistrationRow): EmbedRegistration => ({
	tenantId: r.tenant_id,
	registrationId: r.id,
	workspaceId: r.workspace_id,
	customerId: r.customer_id,
	hostApp: r.host_app,
	profileRef: r.profile_ref,
	brandName: r.brand_name,
	allowedOrigins: r.allowed_origins,
	allowedScopes: r.allowed_scopes,
	monthlyQuota: Number(r.monthly_quota),
});
const connectionPublic = (r: ConnectionRow) => ({
	id: r.id,
	providerRef: r.provider_ref,
	accountRef: r.account_ref,
	status: r.status,
	version: r.version,
});
const jwtScopeDigest = (c: EmbedClaims) =>
	digest({
		actorId: c.actorId,
		origin: c.origin,
		scopes: c.scopes,
		customerId: c.customerId,
		workspaceId: c.workspaceId,
		registrationId: c.registrationId,
		hostApp: c.hostApp,
	});
const stateAAD = (r: EmbedRegistration, id: string, actor: string, stateDigest: string) =>
	Buffer.from(
		canonicalNrj8nJson([
			'f55-pkce-v1',
			r.tenantId,
			r.registrationId,
			r.customerId,
			id,
			actor,
			stateDigest,
		]),
	);
function sealVerifier(value: string, key: Buffer, aad: Buffer) {
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', key, iv);
	cipher.setAAD(aad);
	return [iv, cipher.update(value, 'utf8'), cipher.final(), cipher.getAuthTag()]
		.map((b) => b.toString('hex'))
		.join('.');
}
function openVerifier(value: string, key: Buffer, aad: Buffer) {
	const fields = value.split('.');
	if (fields.length !== 4 || fields.some((v) => !/^(?:[a-f0-9]{2})*$/.test(v))) throw conflict();
	const [iv, one, two, tag] = fields.map((x) => Buffer.from(x, 'hex')),
		cipher = createDecipheriv('aes-256-gcm', key, iv);
	cipher.setAAD(aad);
	cipher.setAuthTag(tag);
	return Buffer.concat([cipher.update(one), cipher.update(two), cipher.final()]).toString('utf8');
}
function providerUrl(
	p: EmbedOAuthProvider,
	origin: string,
	proof: ReturnType<typeof oauthProofKey>,
) {
	const url = new URL(p.authorizationUrl),
		redirect = new URL(p.redirectUri);
	if (
		url.protocol !== 'https:' ||
		url.username ||
		url.password ||
		url.hash ||
		redirect.origin !== origin ||
		redirect.username ||
		redirect.password ||
		redirect.hash ||
		redirect.search ||
		!p.pkceRequired
	)
		throw denied();
	for (const [key, value] of Object.entries({
		response_type: 'code',
		client_id: p.clientId,
		redirect_uri: p.redirectUri,
		scope: p.scopes.join(' '),
		state: proof.state,
		code_challenge: proof.challenge,
		code_challenge_method: 'S256',
	}))
		url.searchParams.set(key, value);
	return url.href;
}
function validateProfile(
	p: Principal,
	i: z.infer<typeof CreateEmbeddedIpaasSchema>,
	r: EmbedProfile,
) {
	if (
		r.tenantId !== p.tenantId ||
		r.workspaceId !== i.workspaceId ||
		r.customerId !== i.customerId ||
		r.hostApp !== i.hostApp ||
		r.profileRef !== i.profileRef ||
		!r.brandName.trim() ||
		r.brandName.length > 120 ||
		r.allowedOrigins.length < 1 ||
		r.allowedOrigins.length > 20 ||
		!r.allowedOrigins.every((o) => NativeOrigin.safeParse(o).success) ||
		new Set(r.allowedOrigins).size !== r.allowedOrigins.length ||
		!Number.isSafeInteger(r.monthlyQuota) ||
		r.monthlyQuota < 1 ||
		r.monthlyQuota > 10000000
	)
		throw denied();
	if (
		!r.allowedScopes.length ||
		r.allowedScopes.length > 6 ||
		new Set(r.allowedScopes).size !== r.allowedScopes.length ||
		!r.allowedScopes.every((s) => EmbedScope.safeParse(s).success)
	)
		throw denied();
}
export class EmbeddedIpaasService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly tx: Nrj8nMutationCoordinator,
		private readonly authority: EmbedAuthority,
		private readonly issuer: string,
		private readonly signKey: KeyObject,
		private readonly verifyKey: (keyId: string) => KeyObject | undefined,
		private readonly pkceKey: Buffer,
	) {
		if (
			pkceKey.length !== 32 ||
			signKey.type !== 'private' ||
			signKey.asymmetricKeyType !== 'ed25519'
		)
			throw unavailable();
	}
	private table(db: SqlQueryExecutor, name: string) {
		return qualifyNrj8nTable(db, name);
	}
	private async read(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
		Id.parse(id);
		const r = (
			await db.query<RegistrationRow>(
				`SELECT * FROM ${this.table(db, 'nrj8n_embedded_ipaas_sdks_f55')} WHERE tenant_id=$1 AND id=$2 ${lock ? 'FOR UPDATE' : ''}`,
				[tenantId, id],
			)
		).rows[0];
		if (!r) throw denied();
		return r;
	}
	private async actor(c: EmbedClaims, r: RegistrationRow, scope: Scope) {
		if (
			r.status !== 'active' ||
			c.customerId !== r.customer_id ||
			c.workspaceId !== r.workspace_id ||
			c.hostApp !== r.host_app ||
			!r.allowed_origins.includes(c.origin) ||
			!c.scopes.every((s) => r.allowed_scopes.includes(s)) ||
			!c.scopes.includes(scope)
		)
			throw denied();
		if (!(await this.authority.allowActor(registration(r), c.actorId, c.origin, c.scopes)))
			throw denied();
	}
	private async session(db: SqlQueryExecutor, c: EmbedClaims, scope: Scope, lock = false) {
		const r = await this.read(db, c.tenantId, c.registrationId, lock);
		if (
			r.status !== 'active' ||
			c.customerId !== r.customer_id ||
			c.workspaceId !== r.workspace_id ||
			c.hostApp !== r.host_app ||
			!r.allowed_origins.includes(c.origin) ||
			!c.scopes.includes(scope) ||
			!c.scopes.every((s) => r.allowed_scopes.includes(s))
		)
			throw denied();
		const s = (
			await db.query<SessionRow>(
				`SELECT actor_id,origin,scope_digest,expires_at,revoked_at FROM ${this.table(db, 'nrj8n_f55_sessions')} WHERE tenant_id=$1 AND registration_id=$2 AND jti=$3 AND expires_at>clock_timestamp() AND revoked_at IS NULL ${lock ? 'FOR UPDATE' : ''}`,
				[c.tenantId, c.registrationId, c.jti],
			)
		).rows[0];
		if (
			!s ||
			s.actor_id !== c.actorId ||
			s.origin !== c.origin ||
			s.scope_digest !== jwtScopeDigest(c) ||
			c.exp <= Math.floor(Date.now() / 1000)
		)
			throw denied();
		return r;
	}
	private async authenticate(
		tenantId: string,
		registrationId: string,
		origin: string,
		token: string,
		scope: Scope,
	) {
		const c = verifyEmbedJwtSignature(token, this.issuer, this.verifyKey);
		if (
			c.tenantId !== tenantId ||
			c.registrationId !== registrationId ||
			c.origin !== NativeOrigin.parse(origin)
		)
			throw denied();
		const r = await this.session(this.db, c, scope);
		await this.actor(c, r, scope);
		const limit = await new PostgresTenantRateLimiter(this.db, {
			capacity: 120,
			refillPerSecond: 2,
		}).consume(tenantId, 'f55:' + registrationId);
		if (!limit.allowed)
			throw new EmbeddedIpaasError(
				429,
				'EMBED_RATE_LIMIT',
				'Embedded customer request rate exceeded.',
			);
		return { c, r };
	}
	private async event(
		db: SqlQueryExecutor,
		p: Principal,
		id: string,
		action: string,
		detail: Nrj8nJson,
	) {
		const started = Date.now(),
			event = buildCloudEventEnvelope({
				type: EMBEDDED_IPAAS_EVENT_TYPE,
				source: '/nrj8n/embedded-ipaas',
				subject: id,
				tenantId: p.tenantId,
				data: { action, detail },
			});
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: 'f55:' + id + ':' + action + ':' + digest(detail),
			topic: EMBEDDED_IPAAS_EVENT_TYPE,
			payload: Json(event),
		});
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: 'R03-F55',
			entityId: id,
			action,
			latencyMs: Math.max(0, Date.now() - started),
		});
	}
	async create(p: Principal, key: string, raw: unknown) {
		const input = CreateEmbeddedIpaasSchema.parse(raw),
			profile = await this.authority.resolveProfile(p, input);
		if (!profile) throw denied();
		validateProfile(p, input, profile);
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f55.register',
				idempotencyKey: key,
				request: Json(input),
			},
			async (db) => {
				const id = randomUUID();
				await db.query(
					`INSERT INTO ${this.table(db, 'nrj8n_embedded_ipaas_sdks_f55')}(tenant_id,id,workspace_id,customer_id,host_app,profile_ref,brand_name,allowed_origins,allowed_scopes,monthly_quota,status,version,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,'active',1,$11)`,
					[
						p.tenantId,
						id,
						profile.workspaceId,
						profile.customerId,
						profile.hostApp,
						profile.profileRef,
						profile.brandName,
						canonicalNrj8nJson(profile.allowedOrigins),
						canonicalNrj8nJson(profile.allowedScopes),
						profile.monthlyQuota,
						p.actorId,
					],
				);
				await this.event(db, p, id, 'registration_created', {
					workspaceId: profile.workspaceId,
					customerId: profile.customerId,
					hostApp: profile.hostApp,
					monthlyQuota: profile.monthlyQuota,
				});
				return { id, status: 'active', version: 1 };
			},
		);
	}
	async getById(p: Principal, id: string) {
		const r = await this.read(this.db, p.tenantId, id);
		if (!(await this.authority.admin(p, registration(r)))) throw denied();
		return { ...registration(r), status: r.status, version: r.version };
	}
	async update(p: Principal, key: string, id: string, raw: unknown) {
		const i = UpdateEmbeddedIpaasSchema.parse(raw),
			r = await this.read(this.db, p.tenantId, id);
		if (!(await this.authority.admin(p, registration(r)))) throw denied();
		return await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f55.registration-state',
				idempotencyKey: key,
				request: Json({ id, i }),
			},
			async (db) => {
				const current = await this.read(db, p.tenantId, id, true);
				if (current.version !== i.version || current.status === 'revoked') throw conflict();
				await db.query(
					`UPDATE ${this.table(db, 'nrj8n_embedded_ipaas_sdks_f55')} SET status=$3,version=version+1 WHERE tenant_id=$1 AND id=$2`,
					[p.tenantId, id, i.status],
				);
				if (i.status !== 'active')
					await db.query(
						`UPDATE ${this.table(db, 'nrj8n_f55_sessions')} SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND registration_id=$2 AND revoked_at IS NULL`,
						[p.tenantId, id],
					);
				if (i.status === 'revoked') {
					const changed = await db.query<{ id: string }>(
						`UPDATE ${this.table(db, 'nrj8n_f55_connections')} SET status='revoked',version=version+1 WHERE tenant_id=$1 AND registration_id=$2 AND status='active' RETURNING id`,
						[p.tenantId, id],
					);
					for (const row of changed.rows)
						await new PostgresNrj8nOutbox(db).enqueue({
							tenantId: p.tenantId,
							eventKey: 'f55:revoke:' + row.id,
							topic: RevokeTopic,
							payload: { registrationId: id, connectionId: row.id, actorId: p.actorId },
						});
				}
				await this.event(db, p, id, 'registration_state', {
					status: i.status,
					version: i.version + 1,
				});
				return { id, status: i.status, version: i.version + 1 };
			},
		);
	}
	async issue(p: Principal, id: string, raw: unknown) {
		const i = IssueEmbedSessionSchema.parse(raw),
			r = await this.read(this.db, p.tenantId, id),
			reg = registration(r);
		if (
			r.status !== 'active' ||
			!(await this.authority.admin(p, reg)) ||
			!reg.allowedOrigins.includes(i.origin) ||
			!i.scopes.every((s) => reg.allowedScopes.includes(s)) ||
			!(await this.authority.allowActor(reg, i.actorId, i.origin, i.scopes))
		)
			throw denied();
		const binding = EmbedBinding.parse({
				tenantId: p.tenantId,
				workspaceId: reg.workspaceId,
				customerId: reg.customerId,
				actorId: i.actorId,
				hostApp: reg.hostApp,
				registrationId: id,
				origin: i.origin,
				scopes: i.scopes,
			}),
			{ token, claims } = issueEmbedJwt(binding, this.issuer, this.signKey);
		await this.tx.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f55.issue-session',
				idempotencyKey: claims.jti,
				request: Json({ id, actorId: i.actorId, origin: i.origin, scopes: i.scopes }),
			},
			async (db) => {
				const current = await this.read(db, p.tenantId, id, true);
				if (current.status !== 'active' || current.version !== r.version) throw conflict();
				await db.query(
					`INSERT INTO ${this.table(db, 'nrj8n_f55_sessions')}(tenant_id,registration_id,jti,actor_id,origin,scope_digest,issued_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,to_timestamp($7),to_timestamp($8))`,
					[
						p.tenantId,
						id,
						claims.jti,
						claims.actorId,
						claims.origin,
						jwtScopeDigest(claims),
						claims.iat,
						claims.exp,
					],
				);
				await this.event(db, p, id, 'session_issued', {
					jti: claims.jti,
					actorId: claims.actorId,
					scopeDigest: jwtScopeDigest(claims),
					expiresAt: claims.exp,
				});
				return { jti: claims.jti };
			},
		);
		return { token, expiresAtMs: claims.exp * 1000, registrationId: id, brandName: reg.brandName };
	}
	async originAllowed(tenantId: string, id: string, origin: string) {
		try {
			const r = await this.read(this.db, tenantId, id);
			return r.status === 'active' && r.allowed_origins.includes(NativeOrigin.parse(origin));
		} catch {
			return false;
		}
	}
	async listConnections(tenantId: string, id: string, origin: string, token: string) {
		const { c } = await this.authenticate(tenantId, id, origin, token, 'connection:read');
		const r = await this.session(this.db, c, 'connection:read');
		const rows = (
			await this.db.query<ConnectionRow>(
				`SELECT id,provider_ref,account_ref,status,version FROM ${this.table(this.db, 'nrj8n_f55_connections')} WHERE tenant_id=$1 AND registration_id=$2 AND status='active' ORDER BY id LIMIT 100`,
				[r.tenant_id, r.id],
			)
		).rows;
		return { registrationId: id, connections: rows.map(connectionPublic) };
	}
	async beginOAuth(tenantId: string, id: string, origin: string, token: string, raw: unknown) {
		const { c, r } = await this.authenticate(tenantId, id, origin, token, 'connection:authorize'),
			i = BeginEmbedOAuthSchema.parse(raw),
			reg = registration(r),
			provider = await this.authority.oauthProvider(reg, c.actorId, i.providerRef);
		if (!provider || provider.providerRef !== i.providerRef) throw denied();
		const proof = oauthProofKey(),
			stateId = randomUUID(),
			url = providerUrl(provider, c.origin, proof),
			expiry = Math.min(c.exp, Math.floor(Date.now() / 1000) + 180);
		if (expiry <= Math.floor(Date.now() / 1000) + 15) throw denied();
		await this.tx.execute(
			{
				tenantId,
				actorId: c.actorId,
				operation: 'f55.oauth-begin',
				idempotencyKey: stateId,
				request: Json({ id, providerRef: i.providerRef, stateDigest: proof.stateDigest }),
			},
			async (db) => {
				await this.session(db, c, 'connection:authorize', true);
				const sealed = sealVerifier(
					proof.verifier,
					this.pkceKey,
					stateAAD(reg, stateId, c.actorId, proof.stateDigest),
				);
				await db.query(
					`INSERT INTO ${this.table(db, 'nrj8n_f55_oauth_states')}(tenant_id,registration_id,id,actor_id,session_jti,provider_ref,origin,state_digest,pkce_verifier_sealed,expires_at,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,to_timestamp($10),'pending')`,
					[
						tenantId,
						id,
						stateId,
						c.actorId,
						c.jti,
						i.providerRef,
						c.origin,
						proof.stateDigest,
						sealed,
						expiry,
					],
				);
				await this.event(db, c, stateId, 'oauth_started', {
					providerRef: i.providerRef,
					registrationId: id,
				});
				return { id: stateId };
			},
		);
		return { authorizationUrl: url, expiresAtMs: expiry * 1000 };
	}
	private async state(db: SqlQueryExecutor, c: EmbedClaims, stateDigest: string, lock = false) {
		const row = (
			await db.query<OAuthRow>(
				`SELECT * FROM ${this.table(db, 'nrj8n_f55_oauth_states')} WHERE tenant_id=$1 AND registration_id=$2 AND state_digest=$3 AND actor_id=$4 AND session_jti=$5 AND origin=$6 AND expires_at>clock_timestamp() ${lock ? 'FOR UPDATE' : ''}`,
				[c.tenantId, c.registrationId, stateDigest, c.actorId, c.jti, c.origin],
			)
		).rows[0];
		if (!row || row.status === 'failed') throw denied();
		return row;
	}
	private validConnection(receipt: EmbedConnectionReceipt, row: OAuthRow, operationRef: string) {
		if (
			receipt.operationRef !== operationRef ||
			receipt.providerRef !== row.provider_ref ||
			!Ref.safeParse(receipt.credentialRef).success ||
			!Ref.safeParse(receipt.accountRef).success
		)
			throw conflict();
	}
	async finishOAuth(tenantId: string, id: string, origin: string, token: string, raw: unknown) {
		const { c, r } = await this.authenticate(tenantId, id, origin, token, 'connection:authorize'),
			i = FinishEmbedOAuthSchema.parse(raw),
			reg = registration(r),
			stateDigest = embedSha256(i.state),
			state = await this.state(this.db, c, stateDigest),
			operationRef = 'oauth:' + state.id;
		if (state.status === 'connected' && state.connection_id) {
			const row = await this.connection(this.db, c, state.connection_id);
			return connectionPublic(row);
		}
		const provider = await this.authority.oauthProvider(reg, c.actorId, state.provider_ref);
		if (!provider) throw denied();
		let receipt = await this.authority.lookupOAuth(
			reg,
			c.actorId,
			state.provider_ref,
			operationRef,
		);
		if (!receipt) {
			if (state.status !== 'pending') throw unavailable();
			const lease = randomUUID();
			const claimed = await this.tx.execute(
				{
					tenantId,
					actorId: c.actorId,
					operation: 'f55.oauth-claim',
					idempotencyKey: lease,
					request: Json({ stateId: state.id }),
				},
				async (db) => {
					await this.session(db, c, 'connection:authorize', true);
					const current = await this.state(db, c, stateDigest, true);
					if (current.status !== 'pending') throw conflict();
					await db.query(
						`UPDATE ${this.table(db, 'nrj8n_f55_oauth_states')} SET status='exchanging',lease_id=$4,version=version+1 WHERE tenant_id=$1 AND registration_id=$2 AND id=$3`,
						[tenantId, id, state.id, lease],
					);
					return { claimed: true };
				},
			);
			if (!claimed.result.claimed) throw conflict();
			const verifier = openVerifier(
				state.pkce_verifier_sealed,
				this.pkceKey,
				stateAAD(reg, state.id, c.actorId, stateDigest),
			);
			// The actual code is exchanged once only. An ambiguous call can only be
			// recovered through the native vault receipt, never by replaying the code.
			receipt = await this.authority.exchangeOAuth(reg, c.actorId, provider, {
				operationRef,
				code: i.code,
				verifier,
			});
		}
		this.validConnection(receipt, state, operationRef);
		const accepted = receipt;
		return (
			await this.tx.execute(
				{
					tenantId,
					actorId: c.actorId,
					operation: 'f55.oauth-complete',
					idempotencyKey: state.id,
					request: Json({ stateId: state.id, operationRef, credentialRef: accepted.credentialRef }),
				},
				async (db) => {
					await this.session(db, c, 'connection:authorize', true);
					const current = await this.state(db, c, stateDigest, true);
					if (current.status !== 'exchanging') throw conflict();
					const connectionId = randomUUID(),
						table = this.table(db, 'nrj8n_f55_connections');
					await db.query(
						`INSERT INTO ${table}(tenant_id,registration_id,id,provider_ref,credential_ref,account_ref,created_by,status,version) VALUES($1,$2,$3,$4,$5,$6,$7,'active',1)`,
						[
							tenantId,
							id,
							connectionId,
							accepted.providerRef,
							accepted.credentialRef,
							accepted.accountRef,
							c.actorId,
						],
					);
					await db.query(
						`UPDATE ${this.table(db, 'nrj8n_f55_oauth_states')} SET status='connected',lease_id=NULL,connection_id=$4,pkce_verifier_sealed='',version=version+1 WHERE tenant_id=$1 AND registration_id=$2 AND id=$3`,
						[tenantId, id, state.id, connectionId],
					);
					await this.event(db, c, connectionId, 'connection_authorized', {
						providerRef: accepted.providerRef,
						registrationId: id,
					});
					return {
						id: connectionId,
						providerRef: accepted.providerRef,
						accountRef: accepted.accountRef,
						status: 'active',
						version: 1,
					};
				},
			)
		).result;
	}
	private async connection(
		db: SqlQueryExecutor,
		c: Pick<EmbedClaims, 'tenantId' | 'registrationId'>,
		id: string,
		lock = false,
	) {
		Id.parse(id);
		const r = (
			await db.query<ConnectionRow>(
				`SELECT * FROM ${this.table(db, 'nrj8n_f55_connections')} WHERE tenant_id=$1 AND registration_id=$2 AND id=$3 ${lock ? 'FOR UPDATE' : ''}`,
				[c.tenantId, c.registrationId, id],
			)
		).rows[0];
		if (!r || r.status !== 'active') throw denied();
		return r;
	}
	private async workflow(c: EmbedClaims, r: RegistrationRow, raw: unknown, key: string) {
		Key.parse(key);
		const { dag } = validateEmbedDag(raw),
			json = canonicalNrj8nJson(dag);
		if (Buffer.byteLength(json, 'utf8') > 262144) throw denied();
		const dagDigest = embedSha256(json),
			connections: Array<{ connectionId: string; credentialRef: string }> = [];
		for (const ref of [
			...new Set(dag.nodes.flatMap((n) => (n.connectionRef ? [n.connectionRef] : []))),
		].sort()) {
			const row = await this.connection(this.db, c, ref);
			connections.push({ connectionId: row.id, credentialRef: row.credential_ref });
		}
		const operationRef = digest([c.tenantId, c.registrationId, c.actorId, key, dagDigest]),
			compiled = await this.authority.compile(registration(r), c.actorId, {
				operationRef,
				dag,
				dagDigest,
				connections,
			});
		if (
			compiled.dagDigest !== dagDigest ||
			!Ref.safeParse(compiled.compileId).success ||
			!Digest.safeParse(compiled.compilerDigest).success ||
			!Number.isSafeInteger(compiled.cost) ||
			compiled.cost < 1 ||
			compiled.cost > Number(r.monthly_quota) ||
			!Number.isSafeInteger(compiled.expiresAtMs) ||
			compiled.expiresAtMs <= Date.now() ||
			compiled.expiresAtMs > Date.now() + 300000
		)
			throw unavailable();
		return { compiled, operationRef, dagDigest, connections };
	}
	async compile(
		tenantId: string,
		id: string,
		origin: string,
		token: string,
		key: string,
		raw: unknown,
	) {
		const { c, r } = await this.authenticate(tenantId, id, origin, token, 'workflow:compile');
		const result = await this.workflow(c, r, raw, key);
		await this.session(this.db, c, 'workflow:compile');
		return {
			compileId: result.compiled.compileId,
			compilerDigest: result.compiled.compilerDigest,
			dagDigest: result.dagDigest,
			cost: result.compiled.cost,
			expiresAtMs: result.compiled.expiresAtMs,
		};
	}
	private async reserve(db: SqlQueryExecutor, r: RegistrationRow, cost: number) {
		const table = this.table(db, 'nrj8n_f55_monthly_quota'),
			month = "date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date";
		await db.query(
			`INSERT INTO ${table}(tenant_id,registration_id,month_start,quota,reserved) VALUES($1,$2,${month},$3,0) ON CONFLICT DO NOTHING`,
			[r.tenant_id, r.id, r.monthly_quota],
		);
		const q = await db.query<{ month_start: string }>(
			`UPDATE ${table} SET reserved=reserved+$3 WHERE tenant_id=$1 AND registration_id=$2 AND month_start=${month} AND reserved+$3<=quota AND reserved+$3<=$4 RETURNING month_start::text`,
			[r.tenant_id, r.id, cost, r.monthly_quota],
		);
		if (q.rowCount !== 1 || !q.rows[0]) throw quotaExceeded();
		return q.rows[0].month_start;
	}
	async execute(
		tenantId: string,
		id: string,
		origin: string,
		token: string,
		key: string,
		raw: unknown,
	) {
		const { c, r } = await this.authenticate(tenantId, id, origin, token, 'workflow:execute'),
			{ compiled, operationRef, dagDigest, connections } = await this.workflow(c, r, raw, key);
		return await this.tx.execute(
			{
				tenantId,
				actorId: c.actorId,
				operation: 'f55.execute:' + id,
				idempotencyKey: key,
				request: Json({ id, dagDigest }),
			},
			async (db) => {
				const locked = await this.session(db, c, 'workflow:execute', true);
				if (compiled.expiresAtMs <= Date.now()) throw unavailable();
				for (const ref of connections) {
					const current = await this.connection(db, c, ref.connectionId, true);
					if (current.credential_ref !== ref.credentialRef) throw denied();
				}
				const month = await this.reserve(db, locked, compiled.cost),
					invocationId = randomUUID();
				await db.query(
					`INSERT INTO ${this.table(db, 'nrj8n_f55_invocations')}(tenant_id,registration_id,id,actor_id,session_jti,month_start,operation_ref,compile_id,connections_json,compiler_digest,cost,status,version) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,'queued',1)`,
					[
						tenantId,
						id,
						invocationId,
						c.actorId,
						c.jti,
						month,
						operationRef,
						compiled.compileId,
						canonicalNrj8nJson(connections),
						compiled.compilerDigest,
						compiled.cost,
					],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId,
					eventKey: 'f55:dispatch:' + operationRef,
					topic: DispatchTopic,
					payload: { registrationId: id, invocationId },
				});
				await this.event(db, c, invocationId, 'invocation_reserved', {
					registrationId: id,
					compilerDigest: compiled.compilerDigest,
					cost: compiled.cost,
				});
				return { id: invocationId, status: 'queued', cost: compiled.cost };
			},
		);
	}
	async invocation(
		tenantId: string,
		id: string,
		origin: string,
		token: string,
		invocationId: string,
	) {
		const { c } = await this.authenticate(tenantId, id, origin, token, 'workflow:read');
		Id.parse(invocationId);
		const row = (
			await this.db.query<InvocationRow>(
				`SELECT * FROM ${this.table(this.db, 'nrj8n_f55_invocations')} WHERE tenant_id=$1 AND registration_id=$2 AND id=$3 AND actor_id=$4`,
				[tenantId, id, invocationId, c.actorId],
			)
		).rows[0];
		if (!row) throw denied();
		return {
			id: row.id,
			status: row.status,
			cost: Number(row.cost),
			executionId: row.receipt_json?.executionId ?? null,
		};
	}
	async revoke(
		tenantId: string,
		id: string,
		origin: string,
		token: string,
		key: string,
		connectionId: string,
	) {
		const { c } = await this.authenticate(tenantId, id, origin, token, 'connection:revoke');
		return await this.tx.execute(
			{
				tenantId,
				actorId: c.actorId,
				operation: 'f55.revoke:' + id,
				idempotencyKey: key,
				request: Json({ id, connectionId }),
			},
			async (db) => {
				await this.session(db, c, 'connection:revoke', true);
				const row = await this.connection(db, c, connectionId, true);
				await db.query(
					`UPDATE ${this.table(db, 'nrj8n_f55_connections')} SET status='revoked',version=version+1 WHERE tenant_id=$1 AND registration_id=$2 AND id=$3`,
					[tenantId, id, connectionId],
				);
				await new PostgresNrj8nOutbox(db).enqueue({
					tenantId,
					eventKey: 'f55:revoke:' + connectionId,
					topic: RevokeTopic,
					payload: { registrationId: id, connectionId, actorId: c.actorId },
				});
				await this.event(db, c, connectionId, 'connection_revocation_queued', {
					providerRef: row.provider_ref,
				});
				return { id: connectionId, status: 'revoked' };
			},
		);
	}
	private async dispatchProof(worker: Principal, registrationId: string, invocationId: string) {
		const r = await this.read(this.db, worker.tenantId, registrationId),
			reg = registration(r);
		if (r.status !== 'active' || !(await this.authority.worker(worker, reg))) throw denied();
		const v = (
			await this.db.query<InvocationRow>(
				`SELECT * FROM ${this.table(this.db, 'nrj8n_f55_invocations')} WHERE tenant_id=$1 AND registration_id=$2 AND id=$3`,
				[worker.tenantId, registrationId, invocationId],
			)
		).rows[0];
		if (!v) throw denied();
		const s = (
			await this.db.query<SessionRow>(
				`SELECT actor_id,origin,scope_digest,expires_at,revoked_at FROM ${this.table(this.db, 'nrj8n_f55_sessions')} WHERE tenant_id=$1 AND registration_id=$2 AND jti=$3 AND revoked_at IS NULL`,
				[worker.tenantId, registrationId, v.session_jti],
			)
		).rows[0];
		if (
			!s ||
			s.actor_id !== v.actor_id ||
			!(await this.authority.allowActor(reg, v.actor_id, s.origin, ['workflow:execute']))
		)
			throw denied();
		for (const ref of v.connections_json) {
			const row = await this.connection(
				this.db,
				{ tenantId: worker.tenantId, registrationId },
				ref.connectionId,
			);
			if (row.credential_ref !== ref.credentialRef) throw denied();
		}
		return { r, reg, v };
	}
	async dispatchNext(worker: Principal) {
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 120, DispatchTopic);
		if (!claim) return null;
		try {
			const { registrationId, invocationId } = z
					.object({ registrationId: Id, invocationId: Id })
					.strict()
					.parse(claim.payload),
				{ reg, v } = await this.dispatchProof(worker, registrationId, invocationId);
			if (v.status !== 'queued') {
				await box.complete(worker.tenantId, claim.id, claim.leaseId);
				return { id: invocationId, status: v.status };
			}
			const request = {
					operationRef: v.operation_ref,
					compileId: v.compile_id,
					compilerDigest: v.compiler_digest,
					cost: Number(v.cost),
				},
				receipt = await this.authority.dispatch(reg, v.actor_id, request);
			if (
				receipt.status !== 'accepted' ||
				receipt.operationRef !== request.operationRef ||
				receipt.compileId !== request.compileId ||
				receipt.compilerDigest !== request.compilerDigest ||
				!Ref.safeParse(receipt.executionId).success
			)
				throw unavailable();
			return (
				await this.tx.execute(
					{
						tenantId: worker.tenantId,
						actorId: worker.actorId,
						operation: 'f55.dispatch-result',
						idempotencyKey: digest([claim.id, claim.leaseId]),
						request: Json({ invocationId, receipt }),
					},
					async (db) => {
						const q = await db.query(
							`UPDATE ${this.table(db, 'nrj8n_f55_invocations')} SET status='accepted',receipt_json=$4::jsonb,version=version+1 WHERE tenant_id=$1 AND registration_id=$2 AND id=$3 AND status='queued'`,
							[worker.tenantId, registrationId, invocationId, canonicalNrj8nJson(receipt)],
						);
						if (
							q.rowCount !== 1 ||
							!(await new PostgresNrj8nOutbox(db).complete(
								worker.tenantId,
								claim.id,
								claim.leaseId,
							))
						)
							throw conflict();
						await this.event(db, worker, invocationId, 'canonical_execution_accepted', {
							executionId: receipt.executionId,
							compilerDigest: receipt.compilerDigest,
						});
						return { id: invocationId, status: 'accepted' };
					},
				)
			).result;
		} catch (error) {
			await box.retry(
				worker.tenantId,
				claim.id,
				claim.leaseId,
				Math.min(300, 2 ** Math.min(claim.attempts, 8)),
			);
			throw error;
		}
	}
	async revokeNext(worker: Principal) {
		const box = new PostgresNrj8nOutbox(this.db),
			[claim] = await box.claim(worker.tenantId, 1, 120, RevokeTopic);
		if (!claim) return null;
		try {
			const { registrationId, connectionId, actorId } = z
					.object({ registrationId: Id, connectionId: Id, actorId: Ref })
					.strict()
					.parse(claim.payload),
				r = await this.read(this.db, worker.tenantId, registrationId),
				reg = registration(r);
			if (!(await this.authority.worker(worker, reg))) throw denied();
			const connection = (
				await this.db.query<ConnectionRow>(
					`SELECT * FROM ${this.table(this.db, 'nrj8n_f55_connections')} WHERE tenant_id=$1 AND registration_id=$2 AND id=$3 AND status='revoked'`,
					[worker.tenantId, registrationId, connectionId],
				)
			).rows[0];
			if (
				!connection ||
				!(await this.authority.revokeCredential(
					reg,
					actorId,
					connection.credential_ref,
					'revoke:' + connectionId,
				))
			)
				throw unavailable();
			await this.tx.execute(
				{
					tenantId: worker.tenantId,
					actorId: worker.actorId,
					operation: 'f55.revoke-result',
					idempotencyKey: digest([claim.id, claim.leaseId]),
					request: Json({ connectionId }),
				},
				async (db) => {
					if (
						!(await new PostgresNrj8nOutbox(db).complete(worker.tenantId, claim.id, claim.leaseId))
					)
						throw conflict();
					await this.event(db, worker, connectionId, 'native_credential_revoked', {
						registrationId,
					});
					return { id: connectionId };
				},
			);
			return { id: connectionId, status: 'revoked' };
		} catch (error) {
			await box.retry(
				worker.tenantId,
				claim.id,
				claim.leaseId,
				Math.min(300, 2 ** Math.min(claim.attempts, 8)),
			);
			throw error;
		}
	}
}
