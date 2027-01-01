import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH10_ALIAS_ENDPOINTS,
	BATCH10_ENDPOINTS,
	BATCH10_FEATURES,
	Batch10ApiError,
	type Batch10FeatureKey,
	type Batch10Record,
	buildAuthHeaders,
	ProdBatch10ControlPlaneClient,
} from '../prod-batch10-client';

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

function makeSampleRecord(overrides: Partial<Batch10Record> = {}): Batch10Record {
	return {
		id: 'rec-1001',
		name: 'prod-batch10-alpha',
		status: 'active',
		version: 2,
		config: { enabled: true },
		createdAt: '2026-12-19T01:00:00Z',
		updatedAt: '2026-12-19T02:00:00Z',
		...overrides,
	};
}

describe('Batch 10 Production Control Plane Client (R03-F46..R03-F50)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 10 features, canonical endpoints, and alias endpoints', () => {
		expect(BATCH10_FEATURES.map((feature) => feature.code)).toEqual([
			'R03-F46',
			'R03-F47',
			'R03-F48',
			'R03-F49',
			'R03-F50',
		]);

		expect(BATCH10_ENDPOINTS).toEqual({
			f46: '/api/v2/nrj8n/shadow-mode-production-replay-prompt-model-eval-diff',
			f47: '/api/v2/nrj8n/deterministic-first-ai-cost-compiler-llm-regex-slm',
			f48: '/api/v2/nrj8n/first-class-typed-mcp-server-client-nodes',
			f49: '/api/v2/nrj8n/tier-1-certified-connector-matrix-health-telemetry',
			f50: '/api/v2/nrj8n/unified-cloudevents-portfolio-event-bus',
		});

		expect(BATCH10_ALIAS_ENDPOINTS).toEqual({
			f46: '/api/v2/nrj8n/f46-shadow-eval',
			f47: '/api/v2/nrj8n/f47-ai-cost-compiler',
			f48: '/api/v2/nrj8n/f48-mcp-typed-nodes',
			f49: '/api/v2/nrj8n/f49-tier1-connectors',
			f50: '/api/v2/nrj8n/f50-cloudevents-bus',
		});
	});

	describe('buildAuthHeaders', () => {
		it('supports bearer token and x-api-key auth without spoofed identity headers', () => {
			const headers = buildAuthHeaders({
				bearerToken: 'tok-live-1001',
				apiKey: 'key-live-1002',
			});

			expect(headers).toEqual({
				Accept: 'application/json',
				Authorization: 'Bearer tok-live-1001',
				'x-api-key': 'key-live-1002',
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
		it('lists records with query parameters on f46 without spoofed identity headers', async () => {
			const sample = makeSampleRecord({ id: 'rec-f46' });
			fetchMock.mockResolvedValueOnce(
				createJsonResponse({
					items: [sample],
					total: 1,
					nextCursor: 'cursor-next',
				}),
			);

			const client = new ProdBatch10ControlPlaneClient({
				baseUrl: 'https://control.nrj8n.internal/',
				auth: { bearerToken: 'bearer-f46' },
				fetchImpl: fetchMock,
			});

			const result = await client.list('f46', {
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
				'https://control.nrj8n.internal/api/v2/nrj8n/shadow-mode-production-replay-prompt-model-eval-diff?limit=20&cursor=cursor-1&status=active',
			);
			expect(requestInit?.method).toBe('GET');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders.Authorization).toBe('Bearer bearer-f46');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('gets a single record by id on f47', async () => {
			const sample = makeSampleRecord({ id: 'rec-f47', name: 'ai-cost-compiler-rule' });
			fetchMock.mockResolvedValueOnce(createJsonResponse(sample, 200));

			const client = new ProdBatch10ControlPlaneClient({
				auth: { apiKey: 'api-key-f47' },
				fetchImpl: fetchMock,
			});

			const result = await client.get('f47', 'rec-f47');
			expect(result).toEqual(sample);

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe(
				'/api/v2/nrj8n/deterministic-first-ai-cost-compiler-llm-regex-slm/rec-f47',
			);
			expect(requestInit?.method).toBe('GET');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['x-api-key']).toBe('api-key-f47');
		});

		it('creates a record on f48 with an explicit Idempotency-Key header', async () => {
			const created = makeSampleRecord({ id: 'rec-f48', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch10ControlPlaneClient({
				auth: { apiKey: 'api-key-f48' },
				fetchImpl: fetchMock,
			});

			const result = await client.create(
				'f48',
				{
					name: 'mcp-typed-node-prod',
					status: 'active',
					config: { transport: 'stdio', strictSchema: true },
				},
				{ idempotencyKey: 'idem-f48-explicit' },
			);

			expect(result).toEqual(created);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/first-class-typed-mcp-server-client-nodes');
			expect(requestInit?.method).toBe('POST');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toBe('idem-f48-explicit');
			expect(sentHeaders['x-api-key']).toBe('api-key-f48');
			expect(sentHeaders['Content-Type']).toBe('application/json');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('auto-generates a non-empty Idempotency-Key header when omitted on create for f49', async () => {
			const created = makeSampleRecord({ id: 'rec-f49', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch10ControlPlaneClient({
				auth: { bearerToken: 'tok-f49' },
				fetchImpl: fetchMock,
			});

			await client.create('f49', {
				name: 'tier1-connector-matrix',
				status: 'draft',
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/tier-1-certified-connector-matrix-health-telemetry');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toMatch(/^nrj8n-f49-.+/);
		});

		it('updates a record on f50 with optimistic lock version and If-Match header', async () => {
			const updated = makeSampleRecord({
				id: 'rec-f50',
				status: 'paused',
				version: 3,
			});
			fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));

			const client = new ProdBatch10ControlPlaneClient({
				auth: { bearerToken: 'tok-f50' },
				fetchImpl: fetchMock,
			});

			const result = await client.update('f50', 'rec-f50', {
				name: 'cloudevents-jetstream-bus',
				status: 'paused',
				version: 2,
			});

			expect(result).toEqual(updated);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/unified-cloudevents-portfolio-event-bus/rec-f50');
			expect(requestInit?.method).toBe('PATCH');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['If-Match']).toBe('"2"');
			expect(JSON.parse(String(requestInit?.body))).toEqual({
				name: 'cloudevents-jetstream-bus',
				status: 'paused',
				version: 2,
			});
		});

		it('removes a record on f50 and handles 204 No Content responses', async () => {
			fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

			const client = new ProdBatch10ControlPlaneClient({
				auth: { apiKey: 'key-f50' },
				fetchImpl: fetchMock,
			});

			const result = await client.remove('f50', 'rec-f50');

			expect(result).toEqual({
				id: 'rec-f50',
				deleted: true,
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/unified-cloudevents-portfolio-event-bus/rec-f50');
			expect(requestInit?.method).toBe('DELETE');
		});

		it('checks health across all five Batch 10 endpoints', async () => {
			const featureKeys: readonly Batch10FeatureKey[] = ['f46', 'f47', 'f48', 'f49', 'f50'];
			const client = new ProdBatch10ControlPlaneClient({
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
				expect(requestUrl).toBe(`${BATCH10_ENDPOINTS[feature]}/health`);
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
			readonly feature: Batch10FeatureKey;
			readonly retryAfter?: string;
		}[] = [
			{
				status: 401,
				code: 'INVALID_TOKEN',
				message: 'Bearer token expired.',
				feature: 'f46',
			},
			{
				status: 403,
				code: 'FORBIDDEN',
				message: 'Insufficient scope for typed MCP nodes.',
				feature: 'f48',
			},
			{
				status: 409,
				code: 'VERSION_CONFLICT',
				message: 'Record version mismatch.',
				feature: 'f49',
			},
			{
				status: 429,
				code: 'RATE_LIMIT_EXCEEDED',
				message: 'Too many control plane requests.',
				feature: 'f50',
				retryAfter: '60',
			},
		];

		for (const testCase of errorCases) {
			it(`propagates ${testCase.status} as Batch10ApiError`, async () => {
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

				const client = new ProdBatch10ControlPlaneClient({
					auth: { bearerToken: 'tok-test' },
					fetchImpl: fetchMock,
				});

				await expect(client.list(testCase.feature)).rejects.toMatchObject({
					name: 'Batch10ApiError',
					status: testCase.status,
					code: testCase.code,
					message: testCase.message,
					retryAfterSeconds: testCase.retryAfter ? Number(testCase.retryAfter) : undefined,
				});
			});
		}

		it('propagates 409 conflict on optimistic-lock update as Batch10ApiError instance', async () => {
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

			const client = new ProdBatch10ControlPlaneClient({
				auth: { bearerToken: 'tok-update' },
				fetchImpl: fetchMock,
			});

			let caughtError: unknown;
			try {
				await client.update('f47', 'rec-conflict', {
					status: 'paused',
					version: 2,
				});
			} catch (err: unknown) {
				caughtError = err;
			}

			expect(caughtError).toBeInstanceOf(Batch10ApiError);
			const apiError = caughtError as Batch10ApiError;
			expect(apiError.status).toBe(409);
			expect(apiError.code).toBe('OPTIMISTIC_LOCK_CONFLICT');
			expect(apiError.details).toEqual({ currentVersion: 3 });
		});
	});

	describe('ProdBatch10ControlPlaneView.vue integrity', () => {
		it('contains valid script setup, template states, and no spoofed identity headers', () => {
			const currentDir = dirname(fileURLToPath(import.meta.url));
			const viewPath = resolve(currentDir, '../ProdBatch10ControlPlaneView.vue');
			const source = readFileSync(viewPath, 'utf-8');

			expect(source).toContain('<script setup lang="ts">');
			expect(source).toContain('ProdBatch10ControlPlaneClient');
			expect(source).toContain('BATCH10_FEATURES');
			expect(source).toContain('data-test-id="prod-batch10-control-plane"');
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
