import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH7_ALIAS_ENDPOINTS,
	BATCH7_ENDPOINTS,
	BATCH7_FEATURES,
	Batch7ApiError,
	type Batch7FeatureKey,
	type Batch7Record,
	buildAuthHeaders,
	ProdBatch7ControlPlaneClient,
} from '../prod-batch7-client';

const SPOOFED_IDENTITY_HEADERS: readonly string[] = [
	'x-nrj8n-api-key',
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

function makeSampleRecord(overrides: Partial<Batch7Record> = {}): Batch7Record {
	return {
		id: 'rec-701',
		name: 'prod-batch7-alpha',
		status: 'active',
		version: 2,
		config: { enabled: true },
		createdAt: '2026-12-19T01:00:00Z',
		updatedAt: '2026-12-19T02:00:00Z',
		...overrides,
	};
}

describe('Batch 7 Production Control Plane Client (R03-F31..R03-F35)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 7 features, canonical endpoints, and alias endpoints', () => {
		expect(BATCH7_FEATURES.map((feature) => feature.code)).toEqual([
			'R03-F31',
			'R03-F32',
			'R03-F33',
			'R03-F34',
			'R03-F35',
		]);

		expect(BATCH7_ENDPOINTS).toEqual({
			f31: '/api/v2/nrj8n/air-gapped-sovereign-docker-helm-bundle',
			f32: '/api/v2/nrj8n/sandboxed-plugin-marketplace-hook-runtime',
			f33: '/api/v2/nrj8n/full-i18n-rtl-regional-compliance-pack',
			f34: '/api/v2/nrj8n/offline-first-responsive-pwa-push-alerts',
			f35: '/api/v2/nrj8n/self-optimizing-autonomous-domain-agent-v2',
		});

		expect(BATCH7_ALIAS_ENDPOINTS).toEqual({
			f31: '/api/v2/nrj8n/f31-sovereign-bundle',
			f32: '/api/v2/nrj8n/f32-plugin-runtime',
			f33: '/api/v2/nrj8n/f33-i18n-rtl',
			f34: '/api/v2/nrj8n/f34-offline-pwa',
			f35: '/api/v2/nrj8n/f35-autonomous-agent',
		});
	});

	describe('buildAuthHeaders', () => {
		it('supports bearer token and x-api-key auth without spoofed identity headers', () => {
			const headers = buildAuthHeaders({
				bearerToken: 'tok-live-701',
				apiKey: 'key-live-702',
			});

			expect(headers).toEqual({
				Accept: 'application/json',
				Authorization: 'Bearer tok-live-701',
				'x-api-key': 'key-live-702',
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
		it('lists records with query parameters on f31 without spoofed identity headers', async () => {
			const sample = makeSampleRecord({ id: 'rec-f31' });
			fetchMock.mockResolvedValueOnce(
				createJsonResponse({
					items: [sample],
					total: 1,
					nextCursor: 'cursor-next',
				}),
			);

			const client = new ProdBatch7ControlPlaneClient({
				baseUrl: 'https://control.nrj8n.internal/',
				auth: { bearerToken: 'bearer-f31' },
				fetchImpl: fetchMock,
			});

			const result = await client.list('f31', {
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
				'https://control.nrj8n.internal/api/v2/nrj8n/air-gapped-sovereign-docker-helm-bundle?limit=20&cursor=cursor-1&status=active',
			);
			expect(requestInit?.method).toBe('GET');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders.Authorization).toBe('Bearer bearer-f31');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('gets a single record by id on f32', async () => {
			const sample = makeSampleRecord({ id: 'rec-f32', name: 'plugin-sandbox-prod' });
			fetchMock.mockResolvedValueOnce(createJsonResponse(sample, 200));

			const client = new ProdBatch7ControlPlaneClient({
				auth: { apiKey: 'api-key-f32' },
				fetchImpl: fetchMock,
			});

			const result = await client.get('f32', 'rec-f32');
			expect(result).toEqual(sample);

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/sandboxed-plugin-marketplace-hook-runtime/rec-f32');
			expect(requestInit?.method).toBe('GET');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['x-api-key']).toBe('api-key-f32');
		});

		it('creates a record on f33 with an explicit Idempotency-Key header', async () => {
			const created = makeSampleRecord({ id: 'rec-f33', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch7ControlPlaneClient({
				auth: { apiKey: 'api-key-f33' },
				fetchImpl: fetchMock,
			});

			const result = await client.create(
				'f33',
				{
					name: 'i18n-rtl-compliance-pack',
					status: 'active',
					config: { rtlEnabled: true, region: 'eu' },
				},
				{ idempotencyKey: 'idem-f33-explicit' },
			);

			expect(result).toEqual(created);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/full-i18n-rtl-regional-compliance-pack');
			expect(requestInit?.method).toBe('POST');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toBe('idem-f33-explicit');
			expect(sentHeaders['x-api-key']).toBe('api-key-f33');
			expect(sentHeaders['Content-Type']).toBe('application/json');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('auto-generates a non-empty Idempotency-Key header when omitted on create for f34', async () => {
			const created = makeSampleRecord({ id: 'rec-f34', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch7ControlPlaneClient({
				auth: { bearerToken: 'tok-f34' },
				fetchImpl: fetchMock,
			});

			await client.create('f34', {
				name: 'offline-pwa-push-profile',
				status: 'draft',
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/offline-first-responsive-pwa-push-alerts');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toMatch(/^nrj8n-f34-.+/);
		});

		it('updates a record on f35 with optimistic lock version and If-Match header', async () => {
			const updated = makeSampleRecord({
				id: 'rec-f35',
				status: 'paused',
				version: 3,
			});
			fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));

			const client = new ProdBatch7ControlPlaneClient({
				auth: { bearerToken: 'tok-f35' },
				fetchImpl: fetchMock,
			});

			const result = await client.update('f35', 'rec-f35', {
				name: 'autonomous-domain-agent-v2',
				status: 'paused',
				version: 2,
			});

			expect(result).toEqual(updated);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/self-optimizing-autonomous-domain-agent-v2/rec-f35');
			expect(requestInit?.method).toBe('PATCH');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['If-Match']).toBe('"2"');
			expect(JSON.parse(String(requestInit?.body))).toEqual({
				name: 'autonomous-domain-agent-v2',
				status: 'paused',
				version: 2,
			});
		});

		it('removes a record on f35 and handles 204 No Content responses', async () => {
			fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

			const client = new ProdBatch7ControlPlaneClient({
				auth: { apiKey: 'key-f35' },
				fetchImpl: fetchMock,
			});

			const result = await client.remove('f35', 'rec-f35');

			expect(result).toEqual({
				id: 'rec-f35',
				deleted: true,
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/self-optimizing-autonomous-domain-agent-v2/rec-f35');
			expect(requestInit?.method).toBe('DELETE');
		});

		it('checks health across all five Batch 7 endpoints', async () => {
			const featureKeys: readonly Batch7FeatureKey[] = ['f31', 'f32', 'f33', 'f34', 'f35'];
			const client = new ProdBatch7ControlPlaneClient({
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
				expect(requestUrl).toBe(`${BATCH7_ENDPOINTS[feature]}/health`);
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
			readonly feature: Batch7FeatureKey;
			readonly retryAfter?: string;
		}[] = [
			{
				status: 401,
				code: 'INVALID_TOKEN',
				message: 'Bearer token expired.',
				feature: 'f31',
			},
			{
				status: 403,
				code: 'FORBIDDEN',
				message: 'Insufficient scope for i18n and regional compliance packs.',
				feature: 'f33',
			},
			{
				status: 409,
				code: 'VERSION_CONFLICT',
				message: 'Record version mismatch.',
				feature: 'f34',
			},
			{
				status: 429,
				code: 'RATE_LIMIT_EXCEEDED',
				message: 'Too many control plane requests.',
				feature: 'f35',
				retryAfter: '60',
			},
		];

		for (const testCase of errorCases) {
			it(`propagates ${testCase.status} as Batch7ApiError`, async () => {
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

				const client = new ProdBatch7ControlPlaneClient({
					auth: { bearerToken: 'tok-test' },
					fetchImpl: fetchMock,
				});

				await expect(client.list(testCase.feature)).rejects.toMatchObject({
					name: 'Batch7ApiError',
					status: testCase.status,
					code: testCase.code,
					message: testCase.message,
					retryAfterSeconds: testCase.retryAfter ? Number(testCase.retryAfter) : undefined,
				});
			});
		}

		it('propagates 409 conflict on optimistic-lock update as Batch7ApiError instance', async () => {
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

			const client = new ProdBatch7ControlPlaneClient({
				auth: { bearerToken: 'tok-update' },
				fetchImpl: fetchMock,
			});

			let caughtError: unknown;
			try {
				await client.update('f32', 'rec-conflict', {
					status: 'paused',
					version: 2,
				});
			} catch (err: unknown) {
				caughtError = err;
			}

			expect(caughtError).toBeInstanceOf(Batch7ApiError);
			const apiError = caughtError as Batch7ApiError;
			expect(apiError.status).toBe(409);
			expect(apiError.code).toBe('OPTIMISTIC_LOCK_CONFLICT');
			expect(apiError.details).toEqual({ currentVersion: 3 });
		});
	});

	describe('ProdBatch7ControlPlaneView.vue integrity', () => {
		it('contains valid script setup, template states, and no spoofed identity headers', () => {
			const currentDir = dirname(fileURLToPath(import.meta.url));
			const viewPath = resolve(currentDir, '../ProdBatch7ControlPlaneView.vue');
			const source = readFileSync(viewPath, 'utf-8');

			expect(source).toContain('<script setup lang="ts">');
			expect(source).toContain('ProdBatch7ControlPlaneClient');
			expect(source).toContain('BATCH7_FEATURES');
			expect(source).toContain('data-test-id="prod-batch7-control-plane"');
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
