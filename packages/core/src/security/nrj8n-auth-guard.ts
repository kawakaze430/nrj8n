import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Centralized fail-closed server-side authentication, tenant isolation, and RBAC guard
 * for nrj8n production API routes.
 *
 * Security invariants enforced:
 * 1. NEVER trusts spoofable client headers (x-tenant-id, x-actor-id, x-actor-roles, x-actor-permissions).
 *    Any request supplying those headers is rejected fail-closed with 403 SPOOFED_IDENTITY_HEADER.
 * 2. API Keys are resolved via SHA-256 lookupHash against an injected database-backed repository
 *    (zero hardcoded keys, zero empty principal maps).
 * 3. Bearer session tokens are verified with HS256 HMAC-SHA256 using crypto.timingSafeEqual
 *    against a validated runtime environment secret (min 32 bytes; fail-closed if missing/weak).
 * 4. Tenant membership and RBAC permissions are loaded from an injected database-backed repository
 *    and checked fail-closed on every request (401 unauthenticated, 403 unauthorized / cross-tenant IDOR).
 */

export const SPOOFABLE_IDENTITY_HEADERS = [
	'x-tenant-id',
	'x-actor-id',
	'x-actor-roles',
	'x-actor-permissions',
] as const;

export interface ApiKeyRecord {
	readonly id: string;
	readonly lookupHash: string;
	readonly actorId: string;
	readonly tenantId: string;
	readonly scopes: readonly string[];
	readonly revokedAt: Date | null;
	readonly expiresAt: Date | null;
}

export interface TenantMembershipRecord {
	readonly actorId: string;
	readonly tenantId: string;
	readonly roles: readonly string[];
	readonly permissions: readonly string[];
	readonly active: boolean;
}

export interface ApiKeyLookupRepository {
	findActiveByLookupHash(lookupHash: string): Promise<ApiKeyRecord | null>;
}

export interface TenantMembershipRepository {
	findMembership(actorId: string, tenantId: string): Promise<TenantMembershipRecord | null>;
}

export interface AuthenticatedPrincipal {
	readonly actorId: string;
	readonly tenantId: string;
	readonly authMethod: 'api_key' | 'session_jwt';
	readonly roles: readonly string[];
	readonly permissions: readonly string[];
	readonly keyId?: string;
}

export class AuthGuardError extends Error {
	public readonly statusCode: 401 | 403 | 500;
	public readonly code: string;

	constructor(statusCode: 401 | 403 | 500, code: string, message: string) {
		super(message);
		this.name = 'AuthGuardError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

export interface AuthGuardConfig {
	readonly jwtSecret: string;
	readonly apiKeyRepo: ApiKeyLookupRepository;
	readonly membershipRepo: TenantMembershipRepository;
	readonly clock?: () => number;
}

export interface IncomingAuthRequest {
	readonly headers: Record<string, string | string[] | undefined>;
}

export function sha256Hex(value: string): string {
	return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function constantTimeEqualUtf8(a: string, b: string): boolean {
	const bufA = Buffer.from(a, 'utf8');
	const bufB = Buffer.from(b, 'utf8');
	if (bufA.length !== bufB.length) {
		return false;
	}
	return timingSafeEqual(bufA, bufB);
}

function getHeader(
	headers: Record<string, string | string[] | undefined>,
	name: string,
): string | undefined {
	const lower = name.toLowerCase();
	const matches = Object.entries(headers).filter(
		([key, value]) => key.toLowerCase() === lower && value !== undefined,
	);
	if (matches.length === 0) return undefined;
	const value = matches[0]?.[1];
	if (matches.length !== 1 || typeof value !== 'string') {
		throw new AuthGuardError(
			401,
			'AMBIGUOUS_CREDENTIALS',
			'Multiple credential values are forbidden.',
		);
	}
	return value;
}

function base64UrlEncode(input: Buffer | string): string {
	const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
	return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(input: string): Buffer {
	const padded = input.replace(/-/g, '+').replace(/_/g, '/');
	const padLen = (4 - (padded.length % 4)) % 4;
	return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

export interface SessionJwtPayload {
	readonly sub: string;
	readonly tid: string;
	readonly exp: number;
	readonly iat?: number;
}

export function signHs256Jwt(payload: SessionJwtPayload, secret: string): string {
	if (!secret || secret.length < 32) {
		throw new AuthGuardError(
			500,
			'AUTH_SECRET_MISCONFIGURED',
			'NRJ8N_AUTH_JWT_SECRET must be configured with at least 32 characters.',
		);
	}
	const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
	const body = base64UrlEncode(JSON.stringify(payload));
	const signingInput = `${header}.${body}`;
	const sig = createHmac('sha256', secret).update(signingInput, 'utf8').digest();
	return `${signingInput}.${base64UrlEncode(sig)}`;
}

export function verifyHs256Jwt(
	token: string,
	secret: string,
	nowEpochSeconds: number,
): SessionJwtPayload {
	if (!secret || secret.length < 32) {
		throw new AuthGuardError(
			500,
			'AUTH_SECRET_MISCONFIGURED',
			'NRJ8N_AUTH_JWT_SECRET must be configured with at least 32 characters.',
		);
	}
	const parts = token.split('.');
	if (parts.length !== 3 || parts.some((part) => !/^[A-Za-z0-9_-]+$/.test(part))) {
		throw new AuthGuardError(401, 'INVALID_TOKEN_FORMAT', 'Malformed bearer token.');
	}
	const [headerB64, payloadB64, sigB64] = parts;
	let header: { alg?: string };
	try {
		header = JSON.parse(base64UrlDecode(headerB64).toString('utf8')) as { alg?: string };
	} catch {
		throw new AuthGuardError(401, 'INVALID_TOKEN_HEADER', 'Unreadable bearer token header.');
	}
	if (header === null || typeof header !== 'object' || Array.isArray(header)) {
		throw new AuthGuardError(
			401,
			'INVALID_TOKEN_HEADER',
			'Bearer token header must be an object.',
		);
	}
	if (header.alg !== 'HS256') {
		throw new AuthGuardError(401, 'UNSUPPORTED_TOKEN_ALG', 'Only HS256 JWT tokens are accepted.');
	}

	const expectedSig = base64UrlEncode(
		createHmac('sha256', secret).update(`${headerB64}.${payloadB64}`, 'utf8').digest(),
	);
	if (!constantTimeEqualUtf8(sigB64, expectedSig)) {
		throw new AuthGuardError(401, 'INVALID_TOKEN_SIGNATURE', 'Bearer token signature mismatch.');
	}

	let payload: Partial<SessionJwtPayload>;
	try {
		payload = JSON.parse(
			base64UrlDecode(payloadB64).toString('utf8'),
		) as Partial<SessionJwtPayload>;
	} catch {
		throw new AuthGuardError(401, 'INVALID_TOKEN_PAYLOAD', 'Unreadable bearer token payload.');
	}

	if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
		throw new AuthGuardError(
			401,
			'INVALID_TOKEN_PAYLOAD',
			'Bearer token payload must be an object.',
		);
	}
	if (
		typeof payload.sub !== 'string' ||
		payload.sub.trim().length === 0 ||
		typeof payload.tid !== 'string' ||
		payload.tid.trim().length === 0 ||
		typeof payload.exp !== 'number' ||
		!Number.isSafeInteger(payload.exp) ||
		(payload.iat !== undefined &&
			(!Number.isSafeInteger(payload.iat) || payload.iat > nowEpochSeconds || payload.iat >= payload.exp))
	) {
		throw new AuthGuardError(401, 'INVALID_TOKEN_CLAIMS', 'Bearer token missing required claims.');
	}

	if (payload.exp <= nowEpochSeconds) {
		throw new AuthGuardError(401, 'TOKEN_EXPIRED', 'Bearer token has expired.');
	}

	return {
		sub: payload.sub,
		tid: payload.tid,
		exp: payload.exp,
		iat: payload.iat,
	};
}

export class Nrj8nAuthGuard {
	private readonly jwtSecret: string;
	private readonly apiKeyRepo: ApiKeyLookupRepository;
	private readonly membershipRepo: TenantMembershipRepository;
	private readonly clock: () => number;

	constructor(config: AuthGuardConfig) {
		if (!config.jwtSecret || config.jwtSecret.trim().length < 32) {
			throw new AuthGuardError(
				500,
				'AUTH_SECRET_MISCONFIGURED',
				'NRJ8N_AUTH_JWT_SECRET must be at least 32 characters (fail-closed).',
			);
		}
		this.jwtSecret = config.jwtSecret;
		this.apiKeyRepo = config.apiKeyRepo;
		this.membershipRepo = config.membershipRepo;
		this.clock = config.clock ?? (() => Date.now());
	}

	public async authenticate(req: IncomingAuthRequest): Promise<AuthenticatedPrincipal> {
		// Fail-closed: reject any spoofable client identity/role headers
		for (const spoofHeader of SPOOFABLE_IDENTITY_HEADERS) {
			const supplied = Object.entries(req.headers).some(
				([key, value]) => key.toLowerCase() === spoofHeader && value !== undefined,
			);
			if (supplied) {
				throw new AuthGuardError(
					403,
					'SPOOFED_IDENTITY_HEADER',
					`Spoofable identity header '${spoofHeader}' is forbidden.`,
				);
			}
		}

		const primaryApiKey = getHeader(req.headers, 'x-n8n-api-key');
		const alternateApiKey = getHeader(req.headers, 'x-api-key');
		const authHeader = getHeader(req.headers, 'authorization');
		if (
			[primaryApiKey, alternateApiKey, authHeader].filter((value) => value !== undefined).length > 1
		) {
			throw new AuthGuardError(
				401,
				'AMBIGUOUS_CREDENTIALS',
				'Supply exactly one credential header.',
			);
		}
		const apiKeyHeader = primaryApiKey ?? alternateApiKey;

		if (apiKeyHeader && apiKeyHeader.trim().length > 0) {
			return this.authenticateApiKey(apiKeyHeader.trim());
		}

		if (authHeader && /^Bearer\s+/i.test(authHeader)) {
			const token = authHeader.replace(/^Bearer\s+/i, '').trim();
			if (token.length === 0) {
				throw new AuthGuardError(401, 'MISSING_CREDENTIALS', 'Empty bearer token.');
			}
			return this.authenticateSessionJwt(token);
		}

		throw new AuthGuardError(
			401,
			'MISSING_CREDENTIALS',
			'Authentication required via valid Bearer JWT or X-N8N-API-KEY.',
		);
	}

	private async authenticateApiKey(rawKey: string): Promise<AuthenticatedPrincipal> {
		const lookupHash = sha256Hex(rawKey);
		const record = await this.apiKeyRepo.findActiveByLookupHash(lookupHash);
		if (!record) {
			throw new AuthGuardError(401, 'INVALID_API_KEY', 'API key not found or inactive.');
		}
		if (record.revokedAt !== null) {
			throw new AuthGuardError(401, 'API_KEY_REVOKED', 'API key has been revoked.');
		}
		const nowMs = this.clock();
		if (record.expiresAt !== null && record.expiresAt.getTime() <= nowMs) {
			throw new AuthGuardError(401, 'API_KEY_EXPIRED', 'API key has expired.');
		}

		const membership = await this.membershipRepo.findMembership(record.actorId, record.tenantId);
		if (!membership?.active) {
			throw new AuthGuardError(
				403,
				'TENANT_MEMBERSHIP_INACTIVE',
				'Actor is not an active tenant member.',
			);
		}

		const allowedPermissions = membership.permissions.filter(
			(p) => record.scopes.includes('*') || record.scopes.includes(p),
		);

		return {
			actorId: record.actorId,
			tenantId: record.tenantId,
			authMethod: 'api_key',
			roles: [...membership.roles],
			permissions: allowedPermissions,
			keyId: record.id,
		};
	}

	private async authenticateSessionJwt(token: string): Promise<AuthenticatedPrincipal> {
		const nowEpochSeconds = Math.floor(this.clock() / 1000);
		const claims = verifyHs256Jwt(token, this.jwtSecret, nowEpochSeconds);

		const membership = await this.membershipRepo.findMembership(claims.sub, claims.tid);
		if (!membership?.active) {
			throw new AuthGuardError(
				403,
				'TENANT_MEMBERSHIP_INACTIVE',
				'Actor is not an active tenant member.',
			);
		}

		return {
			actorId: claims.sub,
			tenantId: claims.tid,
			authMethod: 'session_jwt',
			roles: [...membership.roles],
			permissions: [...membership.permissions],
		};
	}

	public assertPermission(principal: AuthenticatedPrincipal, requiredPermission: string): void {
		if (principal.permissions.includes('*') || principal.permissions.includes(requiredPermission)) {
			return;
		}
		throw new AuthGuardError(
			403,
			'INSUFFICIENT_PERMISSION',
			`Missing required permission: ${requiredPermission}`,
		);
	}

	public assertTenantMatch(principal: AuthenticatedPrincipal, resourceTenantId: string): void {
		if (principal.tenantId !== resourceTenantId) {
			throw new AuthGuardError(
				403,
				'CROSS_TENANT_FORBIDDEN',
				'Cross-tenant access denied (IDOR protection).',
			);
		}
	}
}
