import {
	createPrivateKey,
	createPublicKey,
	type KeyObject,
	randomUUID,
	sign,
	verify,
} from 'node:crypto';
import { CronTime } from 'cron';
import { z } from 'zod';
import {
	PostgresNrj8nOutbox,
	type Nrj8nMutationCoordinator,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	type FeatureStateRow,
	OptimisticLockError,
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import { PostgresBatch5FeatureRepository } from '../db/batch5-postgres-repository';

export const EMBEDDED_ANALYTICS_EVENT_TYPE =
	'com.kestrel.r03.r37_embedded_analytics_executive_dashboards.v1' as const;

const EMBED_JWT_ISSUER = 'nrj8n-r37-bi' as const;
const EMBED_JWT_AUDIENCE = 'r37-embedded-analytics' as const;
const MIN_TOKEN_TTL = 60;
const MAX_TOKEN_TTL = 900;

export const CreateEmbeddedAnalyticsSchema = z.strictObject({
	dashboardName: z.string().trim().min(2).max(128),
	datasetId: z.string().trim().min(2).max(128),
	embedTtlSeconds: z.number().int().min(MIN_TOKEN_TTL).max(MAX_TOKEN_TTL).default(300),
	refreshCron: z.string().trim().min(5).max(64).default('0 */6 * * *'),
	allowedOrigins: z.array(z.string().url()).min(1).max(10),
	widgetSlugs: z
		.array(
			z
				.string()
				.trim()
				.regex(/^[A-Za-z0-9_.-]+$/)
				.max(128),
		)
		.min(1)
		.max(25),
	targetRenderP95Ms: z.number().int().min(10).max(250).default(250),
});

export const UpdateEmbeddedAnalyticsSchema = z.strictObject({
	version: z.number().int().min(1),
	status: z.enum(['active', 'paused', 'revoked']),
	embedTtlSeconds: z.number().int().min(MIN_TOKEN_TTL).max(MAX_TOKEN_TTL).optional(),
	rotateToken: z.boolean().default(false),
});

export type CreateEmbeddedAnalyticsInput = z.input<typeof CreateEmbeddedAnalyticsSchema>;
export type UpdateEmbeddedAnalyticsInput = z.input<typeof UpdateEmbeddedAnalyticsSchema>;

export interface EmbedScope {
	actorId: string;
	tenantId: string;
	dashboardName: string;
	datasetId: string;
	grantId: string;
	origin: string;
	widgetSlugs: readonly string[];
	tokenVersion: number;
}

export interface EmbedJwtPayload {
	readonly iss: typeof EMBED_JWT_ISSUER;
	readonly aud: typeof EMBED_JWT_AUDIENCE;
	readonly sub: string;
	readonly tid: string;
	readonly did: string;
	readonly dataset: string;
	readonly gid: string;
	readonly origin: string;
	readonly widgets: readonly string[];
	readonly ver: number;
	readonly iat: number;
	readonly exp: number;
	readonly jti: string;
}

export interface EmbeddedAnalyticsPayload {
	readonly dashboardName: string;
	readonly datasetId: string;
	readonly embedTtlSeconds: number;
	readonly refreshCron: string;
	readonly allowedOrigins: readonly string[];
	readonly widgetSlugs: readonly string[];
	readonly targetRenderP95Ms: number;
	readonly renderLatencyMs: number | null;
	readonly slaCompliant: boolean | null;
	readonly requestDigestSha256: string;
	readonly tokenVersion: number;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export class EmbeddedAnalyticsError extends Error {
	readonly statusCode: number;
	readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'EmbeddedAnalyticsError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

type KeyMaterial = string | KeyObject;

function requireRsaKey(material: KeyMaterial, type: 'private' | 'public'): KeyObject {
	const key =
		typeof material === 'string'
			? type === 'private'
				? createPrivateKey(material)
				: createPublicKey(material)
			: material;
	const modulusLength = key.asymmetricKeyDetails?.modulusLength;
	if (
		key.type !== type ||
		key.asymmetricKeyType !== 'rsa' ||
		typeof modulusLength !== 'number' ||
		modulusLength < 2048
	) {
		throw new EmbeddedAnalyticsError(
			500,
			'INVALID_RSA_KEY',
			'A 2048-bit or larger RSA key is required.',
		);
	}
	return key;
}

function requireKeyId(keyId: string): void {
	if (!/^[A-Za-z0-9_.-]{1,128}$/.test(keyId)) {
		throw new EmbeddedAnalyticsError(
			500,
			'INVALID_KEY_ID',
			'A valid R37 key identifier is required.',
		);
	}
}

export function normalizeEmbedOrigin(value: string): string {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		throw new EmbeddedAnalyticsError(
			400,
			'INVALID_EMBED_ORIGIN',
			'Origin must be a valid HTTPS origin.',
		);
	}
	if (
		url.protocol !== 'https:' ||
		url.username ||
		url.password ||
		url.pathname !== '/' ||
		url.search ||
		url.hash ||
		url.hostname.includes('*')
	) {
		throw new EmbeddedAnalyticsError(
			400,
			'INVALID_EMBED_ORIGIN',
			'Origin must be HTTPS with no credentials or path.',
		);
	}
	return url.origin;
}

function validScope(scope: EmbedScope): boolean {
	return (
		[scope.actorId, scope.tenantId, scope.dashboardName, scope.datasetId, scope.grantId].every(
			(value) => typeof value === 'string' && !!value.trim() && value.length <= 256,
		) &&
		Array.isArray(scope.widgetSlugs) &&
		scope.widgetSlugs.length > 0 &&
		scope.widgetSlugs.length <= 25 &&
		new Set(scope.widgetSlugs).size === scope.widgetSlugs.length &&
		scope.widgetSlugs.every(
			(slug) => typeof slug === 'string' && /^[A-Za-z0-9_.-]{1,128}$/.test(slug),
		) &&
		Number.isSafeInteger(scope.tokenVersion) &&
		scope.tokenVersion > 0
	);
}

function base64UrlEncodeJson(value: unknown): string {
	return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}

function decodePart(value: string): Buffer | null {
	if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
	const data = Buffer.from(value, 'base64url');
	return data.toString('base64url') === value ? data : null;
}

function parseJsonObject(encoded: Buffer): Record<string, unknown> | null {
	try {
		const parsed: unknown = JSON.parse(encoded.toString('utf8'));
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
		return parsed as Record<string, unknown>;
	} catch {
		return null;
	}
}

export function mintEmbedJwt(
	params: EmbedScope & {
		ttlSeconds: number;
		privateKey: KeyMaterial;
		keyId: string;
		nowEpochSeconds?: number;
	},
): { token: string; payload: EmbedJwtPayload; expiresAt: string } {
	const privateKey = requireRsaKey(params.privateKey, 'private');
	requireKeyId(params.keyId);
	if (!validScope(params)) {
		throw new EmbeddedAnalyticsError(400, 'INVALID_EMBED_SCOPE', 'Invalid embed grant scope.');
	}
	const iat = params.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
	if (
		!Number.isSafeInteger(iat) ||
		iat < 0 ||
		!Number.isSafeInteger(params.ttlSeconds) ||
		params.ttlSeconds < MIN_TOKEN_TTL ||
		params.ttlSeconds > MAX_TOKEN_TTL ||
		!Number.isSafeInteger(iat + params.ttlSeconds) ||
		iat + params.ttlSeconds > 8640000000000
	) {
		throw new EmbeddedAnalyticsError(400, 'INVALID_EMBED_TTL', 'Invalid embed token time or TTL.');
	}
	const exp = iat + params.ttlSeconds;
	const header = { alg: 'RS256', typ: 'JWT', kid: params.keyId } as const;
	const payload: EmbedJwtPayload = {
		iss: EMBED_JWT_ISSUER,
		aud: EMBED_JWT_AUDIENCE,
		sub: params.actorId,
		tid: params.tenantId,
		did: params.dashboardName,
		dataset: params.datasetId,
		gid: params.grantId,
		origin: normalizeEmbedOrigin(params.origin),
		widgets: [...params.widgetSlugs].sort(),
		ver: params.tokenVersion,
		iat,
		exp,
		jti: randomUUID(),
	};
	const signingInput = `${base64UrlEncodeJson(header)}.${base64UrlEncodeJson(payload)}`;
	const signature = sign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), privateKey);
	return {
		token: `${signingInput}.${signature.toString('base64url')}`,
		payload,
		expiresAt: new Date(exp * 1000).toISOString(),
	};
}

type Verification = { valid: true; payload: EmbedJwtPayload } | { valid: false; reason: string };

function validEmbedClaims(
	payload: Record<string, unknown> | null,
	expectedScope: EmbedScope,
	origin: string,
	expectedWidgets: string[],
): payload is Record<string, unknown> & { iat: number; exp: number; jti: string } {
	const widgets = payload?.widgets;
	return !(
		!payload ||
		payload.iss !== EMBED_JWT_ISSUER ||
		payload.aud !== EMBED_JWT_AUDIENCE ||
		payload.sub !== expectedScope.actorId ||
		payload.tid !== expectedScope.tenantId ||
		payload.did !== expectedScope.dashboardName ||
		payload.dataset !== expectedScope.datasetId ||
		payload.gid !== expectedScope.grantId ||
		payload.origin !== origin ||
		!Array.isArray(widgets) ||
		widgets.length !== expectedWidgets.length ||
		!expectedWidgets.every((widget, index) => widget === widgets[index]) ||
		payload.ver !== expectedScope.tokenVersion ||
		typeof payload.jti !== 'string' ||
		!payload.jti ||
		typeof payload.iat !== 'number' ||
		typeof payload.exp !== 'number' ||
		!Number.isSafeInteger(payload.iat) ||
		!Number.isSafeInteger(payload.exp)
	);
}

export function verifyEmbedJwt(
	token: string,
	publicKeyMaterial: KeyMaterial,
	keyId: string,
	expectedScope: EmbedScope,
	nowEpochSeconds?: number,
): Verification {
	const publicKey = requireRsaKey(publicKeyMaterial, 'public');
	requireKeyId(keyId);
	if (!validScope(expectedScope)) return { valid: false, reason: 'INVALID_SCOPE' };
	let origin: string;
	try {
		origin = normalizeEmbedOrigin(expectedScope.origin);
	} catch {
		return { valid: false, reason: 'INVALID_SCOPE' };
	}
	const expectedWidgets = [...expectedScope.widgetSlugs].sort();
	if (typeof token !== 'string' || token.length > 8192) {
		return { valid: false, reason: 'MALFORMED_TOKEN' };
	}
	const parts = token.split('.');
	if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_TOKEN' };
	const [headerB64, payloadB64, signatureB64] = parts;
	if (!headerB64 || !payloadB64 || !signatureB64)
		return { valid: false, reason: 'MALFORMED_TOKEN' };
	const headerBytes = decodePart(headerB64);
	const payloadBytes = decodePart(payloadB64);
	const signature = decodePart(signatureB64);
	if (!headerBytes || !payloadBytes || !signature) {
		return { valid: false, reason: 'MALFORMED_TOKEN' };
	}

	const header = parseJsonObject(headerBytes);
	if (
		!header ||
		header.alg !== 'RS256' ||
		header.typ !== 'JWT' ||
		header.kid !== keyId ||
		Object.keys(header).some((key) => !['alg', 'typ', 'kid'].includes(key))
	)
		return { valid: false, reason: 'INVALID_HEADER' };
	try {
		const signed = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
		if (!verify('RSA-SHA256', signed, publicKey, signature)) {
			return { valid: false, reason: 'INVALID_SIGNATURE' };
		}
	} catch {
		return { valid: false, reason: 'INVALID_SIGNATURE' };
	}
	const payload = parseJsonObject(payloadBytes);
	if (!validEmbedClaims(payload, expectedScope, origin, expectedWidgets))
		return { valid: false, reason: 'INVALID_CLAIMS' };
	const now = nowEpochSeconds ?? Math.floor(Date.now() / 1000);
	if (
		!Number.isSafeInteger(now) ||
		payload.iat < 0 ||
		payload.iat > now ||
		payload.exp - payload.iat < MIN_TOKEN_TTL ||
		payload.exp - payload.iat > MAX_TOKEN_TTL ||
		payload.exp <= now
	)
		return { valid: false, reason: 'INVALID_TOKEN_TIME' };
	return {
		valid: true,
		payload: {
			iss: EMBED_JWT_ISSUER,
			aud: EMBED_JWT_AUDIENCE,
			sub: expectedScope.actorId,
			tid: expectedScope.tenantId,
			did: expectedScope.dashboardName,
			dataset: expectedScope.datasetId,
			gid: expectedScope.grantId,
			origin,
			widgets: expectedWidgets,
			ver: expectedScope.tokenVersion,
			iat: payload.iat,
			exp: payload.exp,
			jti: payload.jti,
		},
	};
}

type Principal = { tenantId: string; actorId: string };
type AnalyticsRow = FeatureStateRow<EmbeddedAnalyticsPayload>;
export type DatasetAuthorizer = (
	principal: Principal,
	datasetId: string,
	dashboardName: string,
	scope: { widgetSlugs: readonly string[]; origins: readonly string[] },
) => Promise<boolean>;

export interface EmbedSigningKeys {
	privateKey: KeyMaterial;
	publicKey: KeyMaterial;
	keyId: string;
}

export class EmbeddedAnalyticsService {
	private readonly repo: PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly keys?: EmbedSigningKeys;
	private readonly authorizeDataset?: DatasetAuthorizer;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly queryBiEngineFn?: (
		dashboardName: string,
		tenantId: string,
		datasetId: string,
	) => Promise<{ renderLatencyMs: number }>;

	constructor(params: {
		repo: PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>;
		ledger: PostgresUsageLedgerRepository;
		keys?: EmbedSigningKeys;
		authorizeDataset?: DatasetAuthorizer;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		queryBiEngineFn?: (
			dashboardName: string,
			tenantId: string,
			datasetId: string,
		) => Promise<{ renderLatencyMs: number }>;
	}) {
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.keys = params.keys;
		this.authorizeDataset = params.authorizeDataset;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.queryBiEngineFn = params.queryBiEngineFn;
		if (this.keys) {
			const privatePart = requireRsaKey(this.keys.privateKey, 'private');
			const publicPart = requireRsaKey(this.keys.publicKey, 'public');
			requireKeyId(this.keys.keyId);
			const derived = createPublicKey(privatePart).export({ type: 'spki', format: 'der' });
			const configured = publicPart.export({ type: 'spki', format: 'der' });
			if (!derived.equals(configured)) {
				throw new EmbeddedAnalyticsError(
					500,
					'RSA_KEY_MISMATCH',
					'R37 signing key pair does not match.',
				);
			}
		}
	}

	private async datasetAllowed(
		principal: Principal,
		datasetId: string,
		dashboardName: string,
		scope: { widgetSlugs: readonly string[]; origins: readonly string[] },
	) {
		return this.authorizeDataset
			? await this.authorizeDataset(principal, datasetId, dashboardName, scope)
			: false;
	}

	private replay(record: AnalyticsRow, digest: string) {
		if (record.payload.requestDigestSha256 !== digest) {
			throw new EmbeddedAnalyticsError(
				409,
				'IDEMPOTENCY_PAYLOAD_CONFLICT',
				'The key already identifies another dashboard grant.',
			);
		}
		return {
			record,
			deduplicated: true,
			degradedFallbackUsed: record.payload.degradedFallbackUsed,
		};
	}

	async create(
		principal: Principal,
		idempotencyKey: string,
		rawInput: CreateEmbeddedAnalyticsInput,
	) {
		const startedAt = Date.now();
		if (
			!principal.tenantId.trim() ||
			!principal.actorId.trim() ||
			!idempotencyKey.trim() ||
			idempotencyKey.length > 256
		) {
			throw new EmbeddedAnalyticsError(
				400,
				'INVALID_EMBED_SCOPE',
				'A valid tenant, actor and idempotency key are required.',
			);
		}
		const input = CreateEmbeddedAnalyticsSchema.parse(rawInput);
		try {
			nextAnalyticsRefresh(input.refreshCron, new Date());
		} catch {
			throw new EmbeddedAnalyticsError(
				400,
				'INVALID_REFRESH_CRON',
				'Invalid dashboard refresh cron.',
			);
		}
		const allowedOrigins = [...new Set(input.allowedOrigins.map(normalizeEmbedOrigin))].sort();
		const widgetSlugs = [...new Set(input.widgetSlugs)].sort();
		if (widgetSlugs.length !== input.widgetSlugs.length) {
			throw new EmbeddedAnalyticsError(400, 'DUPLICATE_WIDGET', 'Widget slugs must be distinct.');
		}
		const requestDigestSha256 = sha256Canonical({
			principal,
			...input,
			allowedOrigins,
			widgetSlugs,
		});
		const authorized = await this.datasetAllowed(principal, input.datasetId, input.dashboardName, {
			widgetSlugs,
			origins: allowedOrigins,
		});
		if (this.authorizeDataset && !authorized) {
			throw new EmbeddedAnalyticsError(
				403,
				'DATASET_FORBIDDEN',
				'Dataset is not authorized for this tenant and actor.',
			);
		}
		const previous = await this.repo.findByIdempotencyKey(principal.tenantId, idempotencyKey);
		if (previous) return this.replay(previous, requestDigestSha256);
		const status = authorized && this.keys ? 'active' : 'paused';
		const payload: EmbeddedAnalyticsPayload = {
			...input,
			allowedOrigins,
			widgetSlugs,
			renderLatencyMs: null,
			slaCompliant: null,
			requestDigestSha256,
			tokenVersion: 1,
			degradedFallbackUsed: true,
			cloudEvent: buildCloudEventEnvelope({
				type: EMBEDDED_ANALYTICS_EVENT_TYPE,
				source: '/nrj8n/analytics/embedded-dashboards',
				subject: input.dashboardName,
				tenantId: principal.tenantId,
				data: { dashboardName: input.dashboardName, datasetId: input.datasetId, status },
			}),
		};
		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status,
			payload,
			auditChecksum: sha256Canonical({ requestDigestSha256, status, tokenVersion: 1 }),
		});
		if (deduplicated) return this.replay(record, requestDigestSha256);
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F23',
			entityId: record.id,
			action: 'create',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});
		const query = this.queryBiEngineFn;
		if (status !== 'active' || !query) {
			return { record, deduplicated: false, degradedFallbackUsed: true };
		}
		const outcome = await this.circuitBreaker.execute<number | null>(
			async () => {
				const result = await query(input.dashboardName, principal.tenantId, input.datasetId);
				if (!Number.isFinite(result.renderLatencyMs) || result.renderLatencyMs < 0) {
					throw new Error('Invalid R37 render observation.');
				}
				return result.renderLatencyMs;
			},
			() => null,
		);
		if (outcome.result === null) return { record, deduplicated: false, degradedFallbackUsed: true };
		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id: record.id,
			expectedVersion: record.version,
			status: record.status,
			payload: { ...record.payload, renderLatencyMs: outcome.result, degradedFallbackUsed: false },
			auditChecksum: sha256Canonical({ requestDigestSha256, renderLatencyMs: outcome.result }),
		});
		return { record: updated, deduplicated: false, degradedFallbackUsed: false };
	}

	async list(tenantId: string, limit = 50, offset = 0) {
		return await this.repo.listByTenant(tenantId, limit, offset);
	}

	async getById(tenantId: string, id: string) {
		return await this.repo.findById(tenantId, id);
	}

	private async requireGrant(principal: Principal, id: string, origin: string) {
		const record = await this.repo.findById(principal.tenantId, id);
		if (!record || record.status !== 'active' || !this.keys) {
			throw new EmbeddedAnalyticsError(
				403,
				'EMBED_GRANT_UNAVAILABLE',
				'An active, authorized R37 grant is required.',
			);
		}
		const normalizedOrigin = normalizeEmbedOrigin(origin);
		if (
			!record.payload.allowedOrigins.includes(normalizedOrigin) ||
			!(await this.datasetAllowed(
				principal,
				record.payload.datasetId,
				record.payload.dashboardName,
				{ widgetSlugs: record.payload.widgetSlugs, origins: [normalizedOrigin] },
			))
		) {
			throw new EmbeddedAnalyticsError(
				403,
				'EMBED_SCOPE_FORBIDDEN',
				'Embed origin or dataset is not authorized.',
			);
		}
		const scope: EmbedScope = {
			actorId: principal.actorId,
			tenantId: principal.tenantId,
			dashboardName: record.payload.dashboardName,
			datasetId: record.payload.datasetId,
			grantId: record.id,
			origin: normalizedOrigin,
			widgetSlugs: record.payload.widgetSlugs,
			tokenVersion: record.payload.tokenVersion,
		};
		return { record, scope, keys: this.keys };
	}

	/** The bearer is returned once to the authorized caller, never stored in a payload. */
	async issueEmbedToken(principal: Principal, id: string, origin: string) {
		const startedAt = Date.now();
		const { record, scope, keys } = await this.requireGrant(principal, id, origin);
		const minted = mintEmbedJwt({
			...scope,
			privateKey: keys.privateKey,
			keyId: keys.keyId,
			ttlSeconds: record.payload.embedTtlSeconds,
		});
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F23',
			entityId: id,
			action: 'issue_embed_token',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});
		return minted;
	}

	async verifyToken(
		token: string,
		principal: Principal,
		id: string,
		origin: string,
	): Promise<Verification> {
		try {
			const { scope, keys } = await this.requireGrant(principal, id, origin);
			return verifyEmbedJwt(token, keys.publicKey, keys.keyId, scope);
		} catch (error) {
			if (error instanceof EmbeddedAnalyticsError && error.statusCode < 500) {
				return { valid: false, reason: 'GRANT_UNAVAILABLE' };
			}
			throw error;
		}
	}

	async update(principal: Principal, id: string, rawInput: UpdateEmbeddedAnalyticsInput) {
		const startedAt = Date.now();
		const input = UpdateEmbeddedAnalyticsSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;
		if (existing.version !== input.version)
			throw new EmbeddedAnalyticsError(409, 'VERSION_CONFLICT', 'Analytics grant version changed.');
		if (existing.status === 'revoked') {
			throw new EmbeddedAnalyticsError(
				409,
				'EMBED_GRANT_REVOKED',
				'Revoked grants cannot be reactivated.',
			);
		}
		if (
			input.status === 'active' &&
			(!this.keys ||
				!(await this.datasetAllowed(
					principal,
					existing.payload.datasetId,
					existing.payload.dashboardName,
					{ widgetSlugs: existing.payload.widgetSlugs, origins: existing.payload.allowedOrigins },
				)))
		) {
			throw new EmbeddedAnalyticsError(
				403,
				'DATASET_FORBIDDEN',
				'An authorized R37 dataset and signing key are required.',
			);
		}
		const tokenVersion = existing.payload.tokenVersion + 1;
		const nextPayload: EmbeddedAnalyticsPayload = {
			...existing.payload,
			embedTtlSeconds: input.embedTtlSeconds ?? existing.payload.embedTtlSeconds,
			tokenVersion,
			cloudEvent: buildCloudEventEnvelope({
				type: EMBEDDED_ANALYTICS_EVENT_TYPE,
				source: '/nrj8n/analytics/embedded-dashboards',
				subject: id,
				tenantId: principal.tenantId,
				data: { status: input.status, tokenVersion },
			}),
		};
		const updated = await this.repo
			.updateWithOptimisticLock({
				tenantId: principal.tenantId,
				id,
				expectedVersion: input.version,
				status: input.status,
				payload: nextPayload,
				auditChecksum: sha256Canonical({
					id,
					tenantId: principal.tenantId,
					status: input.status,
					tokenVersion,
				}),
			})
			.catch((error) => {
				if (error instanceof OptimisticLockError)
					throw new EmbeddedAnalyticsError(
						409,
						'VERSION_CONFLICT',
						'Analytics grant version changed.',
					);
				throw error;
			});
		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F23',
			entityId: id,
			action: input.rotateToken ? 'update_rotate_token' : 'update',
			latencyMs: Math.max(0, Date.now() - startedAt),
		});
		return updated;
	}

	async delete(principal: Principal, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const record = await this.repo.findById(principal.tenantId, id);
		if (!record) return false;
		if (record.status !== 'revoked') {
			throw new EmbeddedAnalyticsError(
				409,
				'EMBED_GRANT_ACTIVE',
				'Revoke the embed grant before deleting it.',
			);
		}
		const deleted = await this.repo.deleteVersioned(principal.tenantId, id, record.version);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F23',
				entityId: id,
				action: 'delete',
				latencyMs: Math.max(0, Date.now() - startedAt),
			});
		}
		return deleted;
	}
}

/** UTC cron; disallow schedules more frequent than once per minute. */
export function nextAnalyticsRefresh(expression: string, from: Date): Date {
	const fields = expression.trim().split(/\s+/);
	if (fields.length !== 5 && (fields.length !== 6 || fields[0] !== '0'))
		throw new EmbeddedAnalyticsError(
			400,
			'INVALID_REFRESH_CRON',
			'Use a five-field UTC cron or fixed zero seconds.',
		);
	const cron = new CronTime(expression, 'UTC'),
		first = cron.getNextDateFrom(from, 'UTC').toJSDate(),
		second = cron.getNextDateFrom(first, 'UTC').toJSDate();
	if (
		!Number.isFinite(first.getTime()) ||
		first <= from ||
		second.getTime() - first.getTime() < 60000
	)
		throw new EmbeddedAnalyticsError(
			400,
			'INVALID_REFRESH_CRON',
			'Dashboard refresh must be at least one minute apart.',
		);
	return first;
}
export async function scheduleAnalyticsRefresh(
	db: SqlQueryExecutor,
	principal: Principal,
	record: AnalyticsRow,
) {
	const table = qualifyNrj8nTable(db, 'nrj8n_f23_refresh_jobs');
	const due =
		record.status === 'active'
			? nextAnalyticsRefresh(record.payload.refreshCron, new Date()).toISOString()
			: null;
	await db.query(
		`INSERT INTO ${table}(tenant_id,grant_id,actor_id,grant_version,next_due,available_at)
		VALUES($1,$2,$3,$4,$5,$5)
		ON CONFLICT(tenant_id,grant_id) DO UPDATE SET actor_id=EXCLUDED.actor_id,grant_version=EXCLUDED.grant_version,
		next_due=EXCLUDED.next_due,available_at=EXCLUDED.available_at,lease_id=NULL,lease_until=NULL,attempts=0,last_error=NULL`,
		[principal.tenantId, record.id, principal.actorId, record.version, due],
	);
}

/** Persist grant, refresh schedule, audit and outbox atomically. No bearer is stored. */
export async function createEmbeddedAnalyticsTransaction(
	coordinator: Nrj8nMutationCoordinator,
	principal: Principal,
	idempotencyKey: string,
	rawInput: CreateEmbeddedAnalyticsInput,
	provider?: { keys: EmbedSigningKeys; authorizeDataset: DatasetAuthorizer },
) {
	const input = CreateEmbeddedAnalyticsSchema.parse(rawInput);
	return await coordinator.execute(
		{
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			operation: 'nrj8n.analytics.grant.create',
			idempotencyKey,
			request: {
				...input,
				allowedOrigins: [...new Set(input.allowedOrigins.map(normalizeEmbedOrigin))].sort(),
				widgetSlugs: [...input.widgetSlugs].sort(),
			},
		},
		async (db) => {
			const service = new EmbeddedAnalyticsService({
				repo: new PostgresBatch5FeatureRepository<EmbeddedAnalyticsPayload>(
					db,
					'nrj8n_report_schedules_f23',
				),
				ledger: new PostgresUsageLedgerRepository(db),
				...provider,
			});
			const created = await service.create(principal, idempotencyKey, input);
			await scheduleAnalyticsRefresh(db, principal, created.record);
			await new PostgresNrj8nOutbox(db).enqueue({
				tenantId: principal.tenantId,
				eventKey: 'f23-grant:' + created.record.id + ':' + created.record.version,
				topic: EMBEDDED_ANALYTICS_EVENT_TYPE,
				payload: {
					grantId: created.record.id,
					status: created.record.status,
					version: created.record.version,
					tokenVersion: created.record.payload.tokenVersion,
				},
			});
			return {
				grantId: created.record.id,
				status: created.record.status,
				version: created.record.version,
				embedAvailable: created.record.status === 'active' && !!provider,
			};
		},
	);
}
