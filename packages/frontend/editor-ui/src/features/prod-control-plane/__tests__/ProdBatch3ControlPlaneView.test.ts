import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH3_FEATURE_ENDPOINTS,
	BATCH3_FEATURES,
	Batch3ApiError,
	Batch3ControlPlaneClient,
	type Batch3FeatureKey,
	type Batch3Record,
	buildAuthHeaders,
} from '../prod-batch3-client';

const SPOOFED_IDENTITY_HEADERS: readonly string[] = [
	'x-user-id',
	'x-tenant-id',
	'x-role',
	'x-roles',
	'x-forwarded-user',
	'x-auth-user',
	'x-impersonate-user',
];

function createJsonResponse(
	body: unknown,
	status = 200,
	headers: Record<string, string> = {},
): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			'Content-Type': 'application/json',
			...headers,
		},
	});
}

function makeSampleRecord(overrides: Partial<Batch3Record> = {}): Batch3Record {
	return {
		id: 'rec-101',
		name: 'prod-hook-alpha',
		status: 'active',
		version: 3,
		config: { sampleRate: 1 },
		createdAt: '2026-12-18T10:00:00Z',
		updatedAt: '2026-12-18T12:00:00Z',
		...overrides,
	};
}

describe('Batch 3 Production Control Plane Client (R03-F11..R03-F15)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 3 features and exact API v2 endpoints', () => {
		expect(BATCH3_FEATURES.map((feature) => feature.code)).toEqual([
			'R03-F11',
			'R03-F12',
			'R03-F13',
			'R03-F14',
			'R03-F15',
		]);

		expect(BATCH3_FEATURE_ENDPOINTS).toEqual({
			f11: '/api/v2/nrj8n/r07-telemetry-error-usage-metering-hook',
			f12: '/api/v2/nrj8n/typed-mcp-server-tool-schema-contract',
			f13: '/api/v2/nrj8n/r03-cloudevents-durable-workflow-bridge',
			f14: '/api/v2/nrj8n/r24-hybrid-lexical-vector-search-adapter',
			f15: '/api/v2/nrj8n/automated-contract-load-regression-ci-suite',
		});
	});

	describe('buildAuthHeaders', () => {
		it('supports bearer token and API key auth without any spoofed identity headers', () => {
			const headers = buildAuthHeaders({
				bearerToken: 'tok-live-123',
				apiKey: 'key-live-456',
			});

			expect(headers).toEqual({
				Accept: 'application/json',
				Authorization: 'Bearer tok-live-123',
				'X-API-Key': 'key-live-456',
			});

			const lowerKeys = Object.keys(headers).map((key) => key.toLowerCase());
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(lowerKeys).not.toContain(forbidden);
			}
		});

		it('omits empty or whitespace-only credentials', () => {
			const headers = buildAuthHeaders({
				bearerToken: '   ',
				apiKey: '',
			});

			expect(headers).toEqual({
				Accept: 'application/json',
			});
		});
	});

	describe('CRUD operations', () => {
		it('lists records with query parameters across Batch 3 endpoints', async () => {
			const sample = makeSampleRecord();
			fetchMock.mockResolvedValueOnce(
				createJsonResponse({
					items: [sample],
					total: 1,
					nextCursor: 'cursor-2',
				}),
			);

			const client = new Batch3ControlPlaneClient({
				baseUrl: 'https://control.nrj8n.internal/',
				auth: { bearerToken: 'bearer-abc' },
				fetchImpl: fetchMock,
			});

			const result = await client.list('f11', {
				limit: 25,
				cursor: 'cursor-1',
				status: 'active',
			});

			expect(result).toEqual({
				items: [sample],
				total: 1,
				nextCursor: 'cursor-2',
			});

			expect(fetchMock).toHaveBeenCalledTimes(1);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe(
				'https://control.nrj8n.internal/api/v2/nrj8n/r07-telemetry-error-usage-metering-hook?limit=25&cursor=cursor-1&status=active',
			);
			expect(requestInit?.method).toBe('GET');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders.Authorization).toBe('Bearer bearer-abc');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('creates a record with an explicit Idempotency-Key header', async () => {
			const created = makeSampleRecord({ id: 'rec-f12', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new Batch3ControlPlaneClient({
				auth: { apiKey: 'api-key-999' },
				fetchImpl: fetchMock,
			});

			const result = await client.create(
				'f12',
				{
					name: 'mcp-schema-v1',
					status: 'active',
					config: { strict: true },
				},
				{ idempotencyKey: 'idem-explicit-001' },
			);

			expect(result).toEqual(created);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/typed-mcp-server-tool-schema-contract');
			expect(requestInit?.method).toBe('POST');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toBe('idem-explicit-001');
			expect(sentHeaders['X-API-Key']).toBe('api-key-999');
			expect(sentHeaders['Content-Type']).toBe('application/json');
		});

		it('auto-generates a non-empty Idempotency-Key header when omitted on create', async () => {
			const created = makeSampleRecord({ id: 'rec-f13', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new Batch3ControlPlaneClient({
				auth: { bearerToken: 'tok-f13' },
				fetchImpl: fetchMock,
			});

			await client.create('f13', {
				name: 'cloudevents-bridge-1',
				status: 'draft',
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r03-cloudevents-durable-workflow-bridge');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toMatch(/^nrj8n-f13-.+/);
		});

		it('updates a record with optimistic lock version and If-Match header', async () => {
			const updated = makeSampleRecord({
				id: 'rec-f14',
				status: 'paused',
				version: 4,
			});
			fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));

			const client = new Batch3ControlPlaneClient({
				auth: { bearerToken: 'tok-f14' },
				fetchImpl: fetchMock,
			});

			const result = await client.update('f14', 'rec-f14', {
				name: 'hybrid-search-adapter',
				status: 'paused',
				version: 3,
			});

			expect(result).toEqual(updated);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r24-hybrid-lexical-vector-search-adapter/rec-f14');
			expect(requestInit?.method).toBe('PATCH');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['If-Match']).toBe('"3"');
			expect(JSON.parse(String(requestInit?.body))).toEqual({
				name: 'hybrid-search-adapter',
				status: 'paused',
				version: 3,
			});
		});

		it('removes a record and handles 204 No Content responses', async () => {
			fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

			const client = new Batch3ControlPlaneClient({
				auth: { apiKey: 'key-f15' },
				fetchImpl: fetchMock,
			});

			const result = await client.remove('f15', 'rec-f15');

			expect(result).toEqual({
				id: 'rec-f15',
				deleted: true,
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/automated-contract-load-regression-ci-suite/rec-f15');
			expect(requestInit?.method).toBe('DELETE');
		});
	});

	describe('HTTP error propagation (401, 403, 409, 429)', () => {
		const errorCases: readonly {
			readonly status: number;
			readonly code: string;
			readonly message: string;
			readonly feature: Batch3FeatureKey;
			readonly retryAfter?: string;
		}[] = [
			{
				status: 401,
				code: 'INVALID_TOKEN',
				message: 'Bearer token expired.',
				feature: 'f11',
			},
			{
				status: 403,
				code: 'INSUFFICIENT_SCOPE',
				message: 'Missing control-plane:write scope.',
				feature: 'f12',
			},
			{
				status: 409,
				code: 'VERSION_CONFLICT',
				message: 'Record version mismatch.',
				feature: 'f14',
			},
			{
				status: 429,
				code: 'RATE_LIMIT_EXCEEDED',
				message: 'Too many control plane requests.',
				feature: 'f15',
				retryAfter: '45',
			},
		];

		for (const testCase of errorCases) {
			it(`propagates ${testCase.status} as Batch3ApiError`, async () => {
				const headers: Record<string, string> = {};
				if (testCase.retryAfter) {
					headers['Retry-After'] = testCase.retryAfter;
				}
				fetchMock.mockResolvedValueOnce(
					createJsonResponse(
						{
							code: testCase.code,
							message: testCase.message,
						},
						testCase.status,
						headers,
					),
				);

				const client = new Batch3ControlPlaneClient({
					auth: { bearerToken: 'tok-test' },
					fetchImpl: fetchMock,
				});

				await expect(client.list(testCase.feature)).rejects.toMatchObject({
					name: 'Batch3ApiError',
					status: testCase.status,
					code: testCase.code,
					message: testCase.message,
					retryAfterSeconds: testCase.retryAfter ? Number(testCase.retryAfter) : undefined,
				});
			});
		}

		it('propagates 409 conflict on optimistic-lock update as Batch3ApiError instance', async () => {
			fetchMock.mockResolvedValueOnce(
				createJsonResponse(
					{
						code: 'OPTIMISTIC_LOCK_CONFLICT',
						message: 'Expected version 2, current version is 3.',
						details: { currentVersion: 3 },
					},
					409,
				),
			);

			const client = new Batch3ControlPlaneClient({
				auth: { bearerToken: 'tok-update' },
				fetchImpl: fetchMock,
			});

			let caughtError: unknown;
			try {
				await client.update('f13', 'rec-conflict', {
					status: 'paused',
					version: 2,
				});
			} catch (err: unknown) {
				caughtError = err;
			}

			expect(caughtError).toBeInstanceOf(Batch3ApiError);
			const apiError = caughtError as Batch3ApiError;
			expect(apiError.status).toBe(409);
			expect(apiError.code).toBe('OPTIMISTIC_LOCK_CONFLICT');
			expect(apiError.details).toEqual({ currentVersion: 3 });
		});
	});
});
