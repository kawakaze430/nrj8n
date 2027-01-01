import { describe, expect, it } from 'vitest';
import {
	type ApiKeyLookupRepository,
	type ApiKeyRecord,
	AuthGuardError,
	Nrj8nAuthGuard,
	sha256Hex,
	signHs256Jwt,
	type TenantMembershipRecord,
	type TenantMembershipRepository,
} from '../nrj8n-auth-guard';

const TEST_SECRET = 'nrj8n-test-jwt-secret-key-minimum-32-bytes-long-001';
const TEST_RAW_KEY = 'nrj8n_live_api_key_9f8e7d6c5b4a3210';

function createStubRepos(options?: {
	apiKey?: ApiKeyRecord | null;
	membership?: TenantMembershipRecord | null;
}) {
	const apiKeyRecord: ApiKeyRecord | null =
		options && 'apiKey' in options
			? (options.apiKey ?? null)
			: {
					id: 'key-001',
					lookupHash: sha256Hex(TEST_RAW_KEY),
					actorId: 'user-alice',
					tenantId: 'tenant-acme',
					scopes: ['workflow:read', 'workflow:write'],
					revokedAt: null,
					expiresAt: null,
				};

	const membershipRecord: TenantMembershipRecord | null =
		options && 'membership' in options
			? (options.membership ?? null)
			: {
					actorId: 'user-alice',
					tenantId: 'tenant-acme',
					roles: ['admin'],
					permissions: ['workflow:read', 'workflow:write', 'workflow:delete'],
					active: true,
				};

	const apiKeyRepo: ApiKeyLookupRepository = {
		async findActiveByLookupHash(lookupHash: string) {
			if (apiKeyRecord && apiKeyRecord.lookupHash === lookupHash) {
				return apiKeyRecord;
			}
			return null;
		},
	};

	const membershipRepo: TenantMembershipRepository = {
		async findMembership(actorId: string, tenantId: string) {
			if (
				membershipRecord &&
				membershipRecord.actorId === actorId &&
				membershipRecord.tenantId === tenantId
			) {
				return membershipRecord;
			}
			return null;
		},
	};

	return { apiKeyRepo, membershipRepo };
}

describe('Nrj8nAuthGuard (fail-closed server-side auth & RBAC)', () => {
	it('rejects weak or missing JWT secrets at construction time', () => {
		const { apiKeyRepo, membershipRepo } = createStubRepos();
		expect(
			() =>
				new Nrj8nAuthGuard({
					jwtSecret: 'too-short',
					apiKeyRepo,
					membershipRepo,
				}),
		).toThrowError(AuthGuardError);
	});

	it('authenticates valid DB-backed API key via SHA-256 lookupHash and intersects scopes with membership', async () => {
		const { apiKeyRepo, membershipRepo } = createStubRepos();
		const guard = new Nrj8nAuthGuard({
			jwtSecret: TEST_SECRET,
			apiKeyRepo,
			membershipRepo,
		});

		const principal = await guard.authenticate({
			headers: { 'x-n8n-api-key': TEST_RAW_KEY },
		});

		expect(principal.actorId).toBe('user-alice');
		expect(principal.tenantId).toBe('tenant-acme');
		expect(principal.authMethod).toBe('api_key');
		expect(principal.permissions).toEqual(['workflow:read', 'workflow:write']);
		expect(() => guard.assertPermission(principal, 'workflow:write')).not.toThrow();
		expect(() => guard.assertPermission(principal, 'workflow:delete')).toThrowError(AuthGuardError);
	});

	it('authenticates valid HS256 Bearer session JWT and enforces tenant isolation', async () => {
		const { apiKeyRepo, membershipRepo } = createStubRepos();
		const nowMs = 1_750_000_000_000;
		const guard = new Nrj8nAuthGuard({
			jwtSecret: TEST_SECRET,
			apiKeyRepo,
			membershipRepo,
			clock: () => nowMs,
		});

		const token = signHs256Jwt(
			{
				sub: 'user-alice',
				tid: 'tenant-acme',
				exp: Math.floor(nowMs / 1000) + 3600,
			},
			TEST_SECRET,
		);

		const principal = await guard.authenticate({
			headers: { authorization: `Bearer ${token}` },
		});

		expect(principal.authMethod).toBe('session_jwt');
		expect(principal.tenantId).toBe('tenant-acme');
		expect(() => guard.assertTenantMatch(principal, 'tenant-acme')).not.toThrow();
		expect(() => guard.assertTenantMatch(principal, 'tenant-other')).toThrowError(AuthGuardError);
	});

	it('rejects spoofable identity/role headers fail-closed with 403', async () => {
		const { apiKeyRepo, membershipRepo } = createStubRepos();
		const guard = new Nrj8nAuthGuard({
			jwtSecret: TEST_SECRET,
			apiKeyRepo,
			membershipRepo,
		});

		for (const header of ['x-tenant-id', 'x-actor-id', 'x-actor-roles', 'x-actor-permissions']) {
			await expect(
				guard.authenticate({
					headers: {
						'x-n8n-api-key': TEST_RAW_KEY,
						[header]: 'spoofed-value',
					},
				}),
			).rejects.toMatchObject({ statusCode: 403, code: 'SPOOFED_IDENTITY_HEADER' });
		}
	});

	it('rejects missing credentials, expired JWTs, and revoked API keys with 401', async () => {
		const nowMs = 1_750_000_000_000;
		const { apiKeyRepo, membershipRepo } = createStubRepos({
			apiKey: {
				id: 'key-revoked',
				lookupHash: sha256Hex(TEST_RAW_KEY),
				actorId: 'user-alice',
				tenantId: 'tenant-acme',
				scopes: ['*'],
				revokedAt: new Date(nowMs - 1000),
				expiresAt: null,
			},
		});
		const guard = new Nrj8nAuthGuard({
			jwtSecret: TEST_SECRET,
			apiKeyRepo,
			membershipRepo,
			clock: () => nowMs,
		});

		await expect(guard.authenticate({ headers: {} })).rejects.toMatchObject({
			statusCode: 401,
			code: 'MISSING_CREDENTIALS',
		});

		await expect(
			guard.authenticate({ headers: { 'x-n8n-api-key': TEST_RAW_KEY } }),
		).rejects.toMatchObject({
			statusCode: 401,
			code: 'API_KEY_REVOKED',
		});

		const expired = signHs256Jwt(
			{ sub: 'user-alice', tid: 'tenant-acme', exp: Math.floor(nowMs / 1000) - 10 },
			TEST_SECRET,
		);
		await expect(
			guard.authenticate({ headers: { authorization: `Bearer ${expired}` } }),
		).rejects.toMatchObject({
			statusCode: 401,
			code: 'TOKEN_EXPIRED',
		});
	});
});
