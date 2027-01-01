import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH9_ALIAS_ENDPOINTS,
	BATCH9_ENDPOINTS,
	BATCH9_FEATURES,
	Batch9ApiError,
	type Batch9FeatureKey,
	type Batch9Record,
	buildAuthHeaders,
	ProdBatch9ControlPlaneClient,
} from '../prod-batch9-client';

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

function makeSampleRecord(overrides: Partial<Batch9Record> = {}): Batch9Record {
	return {
		id: 'rec-901',
		name: 'prod-batch9-alpha',
		status: 'active',
		version: 2,
		config: { enabled: true },
		createdAt: '2026-12-19T01:00:00Z',
		updatedAt: '2026-12-19T02:00:00Z',
		...overrides,
	};
}

describe('Batch 9 Production Control Plane Client (R03-F41..R03-F45)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 9 features, canonical endpoints, and alias endpoints', () => {
		expect(BATCH9_FEATURES.map((feature) => feature.code)).toEqual([
			'R03-F41',
			'R03-F42',
			'R03-F43',
			'R03-F44',
			'R03-F45',
		]);

		expect(BATCH9_ENDPOINTS).toEqual({
			f41: '/api/v2/nrj8n/event-sourced-durable-execution-step-checkpointing',
			f42: '/api/v2/nrj8n/cached-llm-deterministic-replay-time-travel-debugger',
			f43: '/api/v2/nrj8n/zero-trust-per-step-capability-scoped-credentials',
			f44: '/api/v2/nrj8n/runtime-runaway-loop-dollar-token-circuit-breaker',
			f45: '/api/v2/nrj8n/wasmtime-gvisor-isolated-multi-tenant-code-nodes',
		});

		expect(BATCH9_ALIAS_ENDPOINTS).toEqual({
			f41: '/api/v2/nrj8n/f41-durable-execution',
			f42: '/api/v2/nrj8n/f42-llm-replay',
			f43: '/api/v2/nrj8n/f43-capability-credentials',
			f44: '/api/v2/nrj8n/f44-runaway-breaker',
			f45: '/api/v2/nrj8n/f45-code-sandboxes',
		});
	});

	describe('buildAuthHeaders', () => {
		it('supports bearer token and x-api-key auth without spoofed identity headers', () => {
			const headers = buildAuthHeaders({
				bearerToken: 'tok-live-901',
				apiKey: 'key-live-902',
			});

			expect(headers).toEqual({
				Accept: 'application/json',
				Authorization: 'Bearer tok-live-901',
				'x-api-key': 'key-live-902',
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
		it('lists records with query parameters on f41 without spoofed identity headers', async () => {
			const sample = makeSampleRecord({ id: 'rec-f41' });
			fetchMock.mockResolvedValueOnce(
				createJsonResponse({
					items: [sample],
					total: 1,
					nextCursor: 'cursor-next',
				}),
			);

			const client = new ProdBatch9ControlPlaneClient({
				baseUrl: 'https://control.nrj8n.internal/',
				auth: { bearerToken: 'bearer-f41' },
				fetchImpl: fetchMock,
			});

			const result = await client.list('f41', {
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
				'https://control.nrj8n.internal/api/v2/nrj8n/event-sourced-durable-execution-step-checkpointing?limit=20&cursor=cursor-1&status=active',
			);
			expect(requestInit?.method).toBe('GET');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders.Authorization).toBe('Bearer bearer-f41');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('gets a single record by id on f42', async () => {
			const sample = makeSampleRecord({ id: 'rec-f42', name: 'llm-replay-cassette' });
			fetchMock.mockResolvedValueOnce(createJsonResponse(sample, 200));

			const client = new ProdBatch9ControlPlaneClient({
				auth: { apiKey: 'api-key-f42' },
				fetchImpl: fetchMock,
			});

			const result = await client.get('f42', 'rec-f42');
			expect(result).toEqual(sample);

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe(
				'/api/v2/nrj8n/cached-llm-deterministic-replay-time-travel-debugger/rec-f42',
			);
			expect(requestInit?.method).toBe('GET');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['x-api-key']).toBe('api-key-f42');
		});

		it('creates a record on f43 with an explicit Idempotency-Key header', async () => {
			const created = makeSampleRecord({ id: 'rec-f43', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch9ControlPlaneClient({
				auth: { apiKey: 'api-key-f43' },
				fetchImpl: fetchMock,
			});

			const result = await client.create(
				'f43',
				{
					name: 'capability-cred-prod',
					status: 'active',
					config: { scope: 'step:http:read', ttlSeconds: 60 },
				},
				{ idempotencyKey: 'idem-f43-explicit' },
			);

			expect(result).toEqual(created);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/zero-trust-per-step-capability-scoped-credentials');
			expect(requestInit?.method).toBe('POST');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toBe('idem-f43-explicit');
			expect(sentHeaders['x-api-key']).toBe('api-key-f43');
			expect(sentHeaders['Content-Type']).toBe('application/json');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('auto-generates a non-empty Idempotency-Key header when omitted on create for f44', async () => {
			const created = makeSampleRecord({ id: 'rec-f44', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch9ControlPlaneClient({
				auth: { bearerToken: 'tok-f44' },
				fetchImpl: fetchMock,
			});

			await client.create('f44', {
				name: 'runaway-breaker-policy',
				status: 'draft',
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/runtime-runaway-loop-dollar-token-circuit-breaker');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toMatch(/^nrj8n-f44-.+/);
		});

		it('updates a record on f45 with optimistic lock version and If-Match header', async () => {
			const updated = makeSampleRecord({
				id: 'rec-f45',
				status: 'paused',
				version: 3,
			});
			fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));

			const client = new ProdBatch9ControlPlaneClient({
				auth: { bearerToken: 'tok-f45' },
				fetchImpl: fetchMock,
			});

			const result = await client.update('f45', 'rec-f45', {
				name: 'wasmtime-sandbox-profile',
				status: 'paused',
				version: 2,
			});

			expect(result).toEqual(updated);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe(
				'/api/v2/nrj8n/wasmtime-gvisor-isolated-multi-tenant-code-nodes/rec-f45',
			);
			expect(requestInit?.method).toBe('PATCH');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['If-Match']).toBe('"2"');
			expect(JSON.parse(String(requestInit?.body))).toEqual({
				name: 'wasmtime-sandbox-profile',
				status: 'paused',
				version: 2,
			});
		});

		it('removes a record on f45 and handles 204 No Content responses', async () => {
			fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

			const client = new ProdBatch9ControlPlaneClient({
				auth: { apiKey: 'key-f45' },
				fetchImpl: fetchMock,
			});

			const result = await client.remove('f45', 'rec-f45');

			expect(result).toEqual({
				id: 'rec-f45',
				deleted: true,
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe(
				'/api/v2/nrj8n/wasmtime-gvisor-isolated-multi-tenant-code-nodes/rec-f45',
			);
			expect(requestInit?.method).toBe('DELETE');
		});

		it('checks health across all five Batch 9 endpoints', async () => {
			const featureKeys: readonly Batch9FeatureKey[] = ['f41', 'f42', 'f43', 'f44', 'f45'];
			const client = new ProdBatch9ControlPlaneClient({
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
				expect(requestUrl).toBe(`${BATCH9_ENDPOINTS[feature]}/health`);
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
			readonly feature: Batch9FeatureKey;
			readonly retryAfter?: string;
		}[] = [
			{
				status: 401,
				code: 'INVALID_TOKEN',
				message: 'Bearer token expired.',
				feature: 'f41',
			},
			{
				status: 403,
				code: 'FORBIDDEN',
				message: 'Insufficient scope for capability-scoped credentials.',
				feature: 'f43',
			},
			{
				status: 409,
				code: 'VERSION_CONFLICT',
				message: 'Record version mismatch.',
				feature: 'f44',
			},
			{
				status: 429,
				code: 'RATE_LIMIT_EXCEEDED',
				message: 'Too many control plane requests.',
				feature: 'f45',
				retryAfter: '60',
			},
		];

		for (const testCase of errorCases) {
			it(`propagates ${testCase.status} as Batch9ApiError`, async () => {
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

				const client = new ProdBatch9ControlPlaneClient({
					auth: { bearerToken: 'tok-test' },
					fetchImpl: fetchMock,
				});

				await expect(client.list(testCase.feature)).rejects.toMatchObject({
					name: 'Batch9ApiError',
					status: testCase.status,
					code: testCase.code,
					message: testCase.message,
					retryAfterSeconds: testCase.retryAfter ? Number(testCase.retryAfter) : undefined,
				});
			});
		}

		it('propagates 409 conflict on optimistic-lock update as Batch9ApiError instance', async () => {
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

			const client = new ProdBatch9ControlPlaneClient({
				auth: { bearerToken: 'tok-update' },
				fetchImpl: fetchMock,
			});

			let caughtError: unknown;
			try {
				await client.update('f42', 'rec-conflict', {
					status: 'paused',
					version: 2,
				});
			} catch (err: unknown) {
				caughtError = err;
			}

			expect(caughtError).toBeInstanceOf(Batch9ApiError);
			const apiError = caughtError as Batch9ApiError;
			expect(apiError.status).toBe(409);
			expect(apiError.code).toBe('OPTIMISTIC_LOCK_CONFLICT');
			expect(apiError.details).toEqual({ currentVersion: 3 });
		});
	});

	describe('ProdBatch9ControlPlaneView.vue integrity', () => {
		it('contains valid script setup, template states, and no spoofed identity headers', () => {
			const currentDir = dirname(fileURLToPath(import.meta.url));
			const viewPath = resolve(currentDir, '../ProdBatch9ControlPlaneView.vue');
			const source = readFileSync(viewPath, 'utf-8');

			expect(source).toContain('<script setup lang="ts">');
			expect(source).toContain('ProdBatch9ControlPlaneClient');
			expect(source).toContain('BATCH9_FEATURES');
			expect(source).toContain('data-test-id="prod-batch9-control-plane"');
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
