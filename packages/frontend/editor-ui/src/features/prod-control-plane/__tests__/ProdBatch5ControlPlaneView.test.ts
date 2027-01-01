import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH5_ALIAS_ENDPOINTS,
	BATCH5_ENDPOINTS,
	BATCH5_FEATURES,
	Batch5ApiError,
	type Batch5FeatureKey,
	type Batch5Record,
	buildAuthHeaders,
	ProdBatch5ControlPlaneClient,
} from '../prod-batch5-client';

const SPOOFED_IDENTITY_HEADERS: readonly string[] = [
	'x-tenant-id',
	'x-actor-id',
	'x-actor-roles',
	'x-actor-permissions',
	'x-user-id',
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

function makeSampleRecord(overrides: Partial<Batch5Record> = {}): Batch5Record {
	return {
		id: 'rec-501',
		name: 'prod-batch5-alpha',
		status: 'active',
		version: 2,
		config: { enabled: true },
		createdAt: '2026-12-19T01:00:00Z',
		updatedAt: '2026-12-19T02:00:00Z',
		...overrides,
	};
}

describe('Batch 5 Production Control Plane Client (R03-F21..R03-F25)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 5 features, canonical endpoints, and alias endpoints', () => {
		expect(BATCH5_FEATURES.map((feature) => feature.code)).toEqual([
			'R03-F21',
			'R03-F22',
			'R03-F23',
			'R03-F24',
			'R03-F25',
		]);

		expect(BATCH5_ENDPOINTS).toEqual({
			f21: '/api/v2/nrj8n/edge-caching-streaming-latency-optimization',
			f22: '/api/v2/nrj8n/r11-crdt-multiplayer-co-editing-presence',
			f23: '/api/v2/nrj8n/r37-embedded-analytics-executive-dashboards',
			f24: '/api/v2/nrj8n/r01-deterministic-pdf-branded-report-export',
			f25: '/api/v2/nrj8n/r16-feature-flags-controlled-rollout-sdk',
		});

		expect(BATCH5_ALIAS_ENDPOINTS).toEqual({
			f21: '/api/v2/nrj8n/f21-edge-caching',
			f22: '/api/v2/nrj8n/f22-crdt-presence',
			f23: '/api/v2/nrj8n/f23-embedded-analytics',
			f24: '/api/v2/nrj8n/f24-pdf-export',
			f25: '/api/v2/nrj8n/f25-feature-flags',
		});
	});

	describe('buildAuthHeaders', () => {
		it('supports bearer token and x-api-key auth without spoofed identity headers', () => {
			const headers = buildAuthHeaders({
				bearerToken: 'tok-live-501',
				apiKey: 'key-live-502',
			});

			expect(headers).toEqual({
				Accept: 'application/json',
				Authorization: 'Bearer tok-live-501',
				'x-api-key': 'key-live-502',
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

	describe('CRUD and health operations across all 5 endpoints', () => {
		it('lists records with query parameters on f21 without spoofed identity headers', async () => {
			const sample = makeSampleRecord({ id: 'rec-f21' });
			fetchMock.mockResolvedValueOnce(
				createJsonResponse({
					items: [sample],
					total: 1,
					nextCursor: 'cursor-next',
				}),
			);

			const client = new ProdBatch5ControlPlaneClient({
				baseUrl: 'https://control.nrj8n.internal/',
				auth: { bearerToken: 'bearer-f21' },
				fetchImpl: fetchMock,
			});

			const result = await client.list('f21', {
				limit: 20,
				cursor: 'cursor-1',
				status: 'active',
			});

			expect(result).toEqual({
				items: [sample],
				total: 1,
				nextCursor: 'cursor-next',
			});

			expect(fetchMock).toHaveBeenCalledTimes(1);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe(
				'https://control.nrj8n.internal/api/v2/nrj8n/edge-caching-streaming-latency-optimization?limit=20&cursor=cursor-1&status=active',
			);
			expect(requestInit?.method).toBe('GET');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders.Authorization).toBe('Bearer bearer-f21');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('gets a single record by id on f22', async () => {
			const sample = makeSampleRecord({ id: 'rec-f22', name: 'crdt-room-alpha' });
			fetchMock.mockResolvedValueOnce(createJsonResponse(sample, 200));

			const client = new ProdBatch5ControlPlaneClient({
				auth: { apiKey: 'api-key-f22' },
				fetchImpl: fetchMock,
			});

			const result = await client.get('f22', 'rec-f22');
			expect(result).toEqual(sample);

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r11-crdt-multiplayer-co-editing-presence/rec-f22');
			expect(requestInit?.method).toBe('GET');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['x-api-key']).toBe('api-key-f22');
		});

		it('creates a record on f23 with an explicit Idempotency-Key header', async () => {
			const created = makeSampleRecord({ id: 'rec-f23', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch5ControlPlaneClient({
				auth: { apiKey: 'api-key-f23' },
				fetchImpl: fetchMock,
			});

			const result = await client.create(
				'f23',
				{
					name: 'exec-kpi-dashboard',
					status: 'active',
					config: { refreshSeconds: 60 },
				},
				{ idempotencyKey: 'idem-f23-explicit' },
			);

			expect(result).toEqual(created);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r37-embedded-analytics-executive-dashboards');
			expect(requestInit?.method).toBe('POST');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toBe('idem-f23-explicit');
			expect(sentHeaders['x-api-key']).toBe('api-key-f23');
			expect(sentHeaders['Content-Type']).toBe('application/json');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('auto-generates a non-empty Idempotency-Key header when omitted on create for f24', async () => {
			const created = makeSampleRecord({ id: 'rec-f24', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch5ControlPlaneClient({
				auth: { bearerToken: 'tok-f24' },
				fetchImpl: fetchMock,
			});

			await client.create('f24', {
				name: 'branded-quarterly-pdf',
				status: 'draft',
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r01-deterministic-pdf-branded-report-export');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toMatch(/^nrj8n-f24-.+/);
		});

		it('updates a record on f25 with optimistic lock version and If-Match header', async () => {
			const updated = makeSampleRecord({
				id: 'rec-f25',
				status: 'paused',
				version: 3,
			});
			fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));

			const client = new ProdBatch5ControlPlaneClient({
				auth: { bearerToken: 'tok-f25' },
				fetchImpl: fetchMock,
			});

			const result = await client.update('f25', 'rec-f25', {
				name: 'checkout-rollout-flag',
				status: 'paused',
				version: 2,
			});

			expect(result).toEqual(updated);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r16-feature-flags-controlled-rollout-sdk/rec-f25');
			expect(requestInit?.method).toBe('PATCH');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['If-Match']).toBe('"2"');
			expect(JSON.parse(String(requestInit?.body))).toEqual({
				name: 'checkout-rollout-flag',
				status: 'paused',
				version: 2,
			});
		});

		it('removes a record on f25 and handles 204 No Content responses', async () => {
			fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

			const client = new ProdBatch5ControlPlaneClient({
				auth: { apiKey: 'key-f25' },
				fetchImpl: fetchMock,
			});

			const result = await client.remove('f25', 'rec-f25');

			expect(result).toEqual({
				id: 'rec-f25',
				deleted: true,
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r16-feature-flags-controlled-rollout-sdk/rec-f25');
			expect(requestInit?.method).toBe('DELETE');
		});

		it('checks health across all five Batch 5 endpoints', async () => {
			const featureKeys: readonly Batch5FeatureKey[] = ['f21', 'f22', 'f23', 'f24', 'f25'];
			const client = new ProdBatch5ControlPlaneClient({
				auth: { apiKey: 'key-health' },
				fetchImpl: fetchMock,
			});

			for (const feature of featureKeys) {
				fetchMock.mockResolvedValueOnce(
					createJsonResponse({
						status: 'healthy',
						timestamp: '2026-12-19T03:00:00Z',
						details: { feature },
					}),
				);

				const health = await client.health(feature);
				expect(health).toEqual({
					status: 'healthy',
					feature,
					timestamp: '2026-12-19T03:00:00Z',
					details: { feature },
				});
			}

			expect(fetchMock).toHaveBeenCalledTimes(5);
			featureKeys.forEach((feature, index) => {
				const [requestUrl, requestInit] = fetchMock.mock.calls[index];
				expect(requestUrl).toBe(`${BATCH5_ENDPOINTS[feature]}/health`);
				expect(requestInit?.method).toBe('GET');
				const sentHeaders = requestInit?.headers as Record<string, string>;
				expect(sentHeaders['x-api-key']).toBe('key-health');
				for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
					expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
				}
			});
		});
	});

	describe('HTTP error propagation (401, 403, 409, 429)', () => {
		const errorCases: readonly {
			readonly status: number;
			readonly code: string;
			readonly message: string;
			readonly feature: Batch5FeatureKey;
			readonly retryAfter?: string;
		}[] = [
			{
				status: 401,
				code: 'INVALID_TOKEN',
				message: 'Bearer token expired.',
				feature: 'f21',
			},
			{
				status: 403,
				code: 'FORBIDDEN',
				message: 'Insufficient scope for analytics dashboards.',
				feature: 'f23',
			},
			{
				status: 409,
				code: 'VERSION_CONFLICT',
				message: 'Record version mismatch.',
				feature: 'f24',
			},
			{
				status: 429,
				code: 'RATE_LIMIT_EXCEEDED',
				message: 'Too many control plane requests.',
				feature: 'f25',
				retryAfter: '60',
			},
		];

		for (const testCase of errorCases) {
			it(`propagates ${testCase.status} as Batch5ApiError`, async () => {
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

				const client = new ProdBatch5ControlPlaneClient({
					auth: { bearerToken: 'tok-test' },
					fetchImpl: fetchMock,
				});

				await expect(client.list(testCase.feature)).rejects.toMatchObject({
					name: 'Batch5ApiError',
					status: testCase.status,
					code: testCase.code,
					message: testCase.message,
					retryAfterSeconds: testCase.retryAfter ? Number(testCase.retryAfter) : undefined,
				});
			});
		}

		it('propagates 409 conflict on optimistic-lock update as Batch5ApiError instance', async () => {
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

			const client = new ProdBatch5ControlPlaneClient({
				auth: { bearerToken: 'tok-update' },
				fetchImpl: fetchMock,
			});

			let caughtError: unknown;
			try {
				await client.update('f22', 'rec-conflict', {
					status: 'paused',
					version: 2,
				});
			} catch (err: unknown) {
				caughtError = err;
			}

			expect(caughtError).toBeInstanceOf(Batch5ApiError);
			const apiError = caughtError as Batch5ApiError;
			expect(apiError.status).toBe(409);
			expect(apiError.code).toBe('OPTIMISTIC_LOCK_CONFLICT');
			expect(apiError.details).toEqual({ currentVersion: 3 });
		});
	});

	describe('ProdBatch5ControlPlaneView.vue integrity', () => {
		it('contains valid script setup, template states, and no spoofed identity headers', () => {
			const currentDir = dirname(fileURLToPath(import.meta.url));
			const viewPath = resolve(currentDir, '../ProdBatch5ControlPlaneView.vue');
			const source = readFileSync(viewPath, 'utf-8');

			expect(source).toContain('<script setup lang="ts">');
			expect(source).toContain('ProdBatch5ControlPlaneClient');
			expect(source).toContain('BATCH5_FEATURES');
			expect(source).toContain('data-test-id="prod-batch5-control-plane"');
			expect(source).toContain('data-test-id="loading-banner"');
			expect(source).toContain('data-test-id="error-banner"');
			expect(source).toContain('data-test-id="status-banner"');
			expect(source).toContain('data-test-id="health-badge"');
			expect(source).toContain('data-test-id="create-record-form"');
			expect(source).toContain('data-test-id="record-inspector"');
			expect(source).toContain('data-test-id="records-table"');
			expect(source).toContain('handleOptimisticUpdate');
			expect(source).toContain('handleInspect');
			expect(source).toContain('handleDelete');
			expect(source).toContain('Healthy');
			expect(source).toContain('Degraded');

			const lowerSource = source.toLowerCase();
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(lowerSource).not.toContain(forbidden);
			}
		});
	});
});
