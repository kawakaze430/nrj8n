import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH6_ALIAS_ENDPOINTS,
	BATCH6_ENDPOINTS,
	BATCH6_FEATURES,
	Batch6ApiError,
	type Batch6FeatureKey,
	type Batch6Record,
	buildAuthHeaders,
	ProdBatch6ControlPlaneClient,
} from '../prod-batch6-client';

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

function makeSampleRecord(overrides: Partial<Batch6Record> = {}): Batch6Record {
	return {
		id: 'rec-601',
		name: 'prod-batch6-alpha',
		status: 'active',
		version: 2,
		config: { enabled: true },
		createdAt: '2026-12-19T01:00:00Z',
		updatedAt: '2026-12-19T02:00:00Z',
		...overrides,
	};
}

describe('Batch 6 Production Control Plane Client (R03-F26..R03-F30)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 6 features, canonical endpoints, and alias endpoints', () => {
		expect(BATCH6_FEATURES.map((feature) => feature.code)).toEqual([
			'R03-F26',
			'R03-F27',
			'R03-F28',
			'R03-F29',
			'R03-F30',
		]);

		expect(BATCH6_ENDPOINTS).toEqual({
			f26: '/api/v2/nrj8n/r25-branded-email-edge-inbound-reply-pipe',
			f27: '/api/v2/nrj8n/sso-saml-oidc-scim-immutable-audit-log',
			f28: '/api/v2/nrj8n/r42-lightrag-multi-hop-context-enrichment',
			f29: '/api/v2/nrj8n/r02-multilingual-tts-r10-voice-command-mode',
			f30: '/api/v2/nrj8n/r34-neural-ocr-r43-attachment-ingestion',
		});

		expect(BATCH6_ALIAS_ENDPOINTS).toEqual({
			f26: '/api/v2/nrj8n/f26-branded-email',
			f27: '/api/v2/nrj8n/f27-sso-scim-audit',
			f28: '/api/v2/nrj8n/f28-lightrag-graph',
			f29: '/api/v2/nrj8n/f29-voice-tts',
			f30: '/api/v2/nrj8n/f30-neural-ocr',
		});
	});

	describe('buildAuthHeaders', () => {
		it('supports bearer token and x-api-key auth without spoofed identity headers', () => {
			const headers = buildAuthHeaders({
				bearerToken: 'tok-live-601',
				apiKey: 'key-live-602',
			});

			expect(headers).toEqual({
				Accept: 'application/json',
				Authorization: 'Bearer tok-live-601',
				'x-api-key': 'key-live-602',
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
		it('lists records with query parameters on f26 without spoofed identity headers', async () => {
			const sample = makeSampleRecord({ id: 'rec-f26' });
			fetchMock.mockResolvedValueOnce(
				createJsonResponse({
					items: [sample],
					total: 1,
					nextCursor: 'cursor-next',
				}),
			);

			const client = new ProdBatch6ControlPlaneClient({
				baseUrl: 'https://control.nrj8n.internal/',
				auth: { bearerToken: 'bearer-f26' },
				fetchImpl: fetchMock,
			});

			const result = await client.list('f26', {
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
				'https://control.nrj8n.internal/api/v2/nrj8n/r25-branded-email-edge-inbound-reply-pipe?limit=20&cursor=cursor-1&status=active',
			);
			expect(requestInit?.method).toBe('GET');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders.Authorization).toBe('Bearer bearer-f26');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('gets a single record by id on f27', async () => {
			const sample = makeSampleRecord({ id: 'rec-f27', name: 'sso-okta-prod' });
			fetchMock.mockResolvedValueOnce(createJsonResponse(sample, 200));

			const client = new ProdBatch6ControlPlaneClient({
				auth: { apiKey: 'api-key-f27' },
				fetchImpl: fetchMock,
			});

			const result = await client.get('f27', 'rec-f27');
			expect(result).toEqual(sample);

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/sso-saml-oidc-scim-immutable-audit-log/rec-f27');
			expect(requestInit?.method).toBe('GET');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['x-api-key']).toBe('api-key-f27');
		});

		it('creates a record on f28 with an explicit Idempotency-Key header', async () => {
			const created = makeSampleRecord({ id: 'rec-f28', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch6ControlPlaneClient({
				auth: { apiKey: 'api-key-f28' },
				fetchImpl: fetchMock,
			});

			const result = await client.create(
				'f28',
				{
					name: 'lightrag-knowledge-graph',
					status: 'active',
					config: { maxHops: 3 },
				},
				{ idempotencyKey: 'idem-f28-explicit' },
			);

			expect(result).toEqual(created);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r42-lightrag-multi-hop-context-enrichment');
			expect(requestInit?.method).toBe('POST');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toBe('idem-f28-explicit');
			expect(sentHeaders['x-api-key']).toBe('api-key-f28');
			expect(sentHeaders['Content-Type']).toBe('application/json');
			for (const forbidden of SPOOFED_IDENTITY_HEADERS) {
				expect(Object.keys(sentHeaders).map((key) => key.toLowerCase())).not.toContain(forbidden);
			}
		});

		it('auto-generates a non-empty Idempotency-Key header when omitted on create for f29', async () => {
			const created = makeSampleRecord({ id: 'rec-f29', version: 1 });
			fetchMock.mockResolvedValueOnce(createJsonResponse(created, 201));

			const client = new ProdBatch6ControlPlaneClient({
				auth: { bearerToken: 'tok-f29' },
				fetchImpl: fetchMock,
			});

			await client.create('f29', {
				name: 'multilingual-voice-profile',
				status: 'draft',
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r02-multilingual-tts-r10-voice-command-mode');
			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['Idempotency-Key']).toMatch(/^nrj8n-f29-.+/);
		});

		it('updates a record on f30 with optimistic lock version and If-Match header', async () => {
			const updated = makeSampleRecord({
				id: 'rec-f30',
				status: 'paused',
				version: 3,
			});
			fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));

			const client = new ProdBatch6ControlPlaneClient({
				auth: { bearerToken: 'tok-f30' },
				fetchImpl: fetchMock,
			});

			const result = await client.update('f30', 'rec-f30', {
				name: 'invoice-neural-ocr-pipe',
				status: 'paused',
				version: 2,
			});

			expect(result).toEqual(updated);
			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r34-neural-ocr-r43-attachment-ingestion/rec-f30');
			expect(requestInit?.method).toBe('PATCH');

			const sentHeaders = requestInit?.headers as Record<string, string>;
			expect(sentHeaders['If-Match']).toBe('"2"');
			expect(JSON.parse(String(requestInit?.body))).toEqual({
				name: 'invoice-neural-ocr-pipe',
				status: 'paused',
				version: 2,
			});
		});

		it('removes a record on f30 and handles 204 No Content responses', async () => {
			fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

			const client = new ProdBatch6ControlPlaneClient({
				auth: { apiKey: 'key-f30' },
				fetchImpl: fetchMock,
			});

			const result = await client.remove('f30', 'rec-f30');

			expect(result).toEqual({
				id: 'rec-f30',
				deleted: true,
			});

			const [requestUrl, requestInit] = fetchMock.mock.calls[0];
			expect(requestUrl).toBe('/api/v2/nrj8n/r34-neural-ocr-r43-attachment-ingestion/rec-f30');
			expect(requestInit?.method).toBe('DELETE');
		});

		it('checks health across all five Batch 6 endpoints', async () => {
			const featureKeys: readonly Batch6FeatureKey[] = ['f26', 'f27', 'f28', 'f29', 'f30'];
			const client = new ProdBatch6ControlPlaneClient({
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
				expect(requestUrl).toBe(`${BATCH6_ENDPOINTS[feature]}/health`);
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
			readonly feature: Batch6FeatureKey;
			readonly retryAfter?: string;
		}[] = [
			{
				status: 401,
				code: 'INVALID_TOKEN',
				message: 'Bearer token expired.',
				feature: 'f26',
			},
			{
				status: 403,
				code: 'FORBIDDEN',
				message: 'Insufficient scope for LightRAG enrichment graphs.',
				feature: 'f28',
			},
			{
				status: 409,
				code: 'VERSION_CONFLICT',
				message: 'Record version mismatch.',
				feature: 'f29',
			},
			{
				status: 429,
				code: 'RATE_LIMIT_EXCEEDED',
				message: 'Too many control plane requests.',
				feature: 'f30',
				retryAfter: '60',
			},
		];

		for (const testCase of errorCases) {
			it(`propagates ${testCase.status} as Batch6ApiError`, async () => {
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

				const client = new ProdBatch6ControlPlaneClient({
					auth: { bearerToken: 'tok-test' },
					fetchImpl: fetchMock,
				});

				await expect(client.list(testCase.feature)).rejects.toMatchObject({
					name: 'Batch6ApiError',
					status: testCase.status,
					code: testCase.code,
					message: testCase.message,
					retryAfterSeconds: testCase.retryAfter ? Number(testCase.retryAfter) : undefined,
				});
			});
		}

		it('propagates 409 conflict on optimistic-lock update as Batch6ApiError instance', async () => {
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

			const client = new ProdBatch6ControlPlaneClient({
				auth: { bearerToken: 'tok-update' },
				fetchImpl: fetchMock,
			});

			let caughtError: unknown;
			try {
				await client.update('f27', 'rec-conflict', {
					status: 'paused',
					version: 2,
				});
			} catch (err: unknown) {
				caughtError = err;
			}

			expect(caughtError).toBeInstanceOf(Batch6ApiError);
			const apiError = caughtError as Batch6ApiError;
			expect(apiError.status).toBe(409);
			expect(apiError.code).toBe('OPTIMISTIC_LOCK_CONFLICT');
			expect(apiError.details).toEqual({ currentVersion: 3 });
		});
	});

	describe('ProdBatch6ControlPlaneView.vue integrity', () => {
		it('contains valid script setup, template states, and no spoofed identity headers', () => {
			const currentDir = dirname(fileURLToPath(import.meta.url));
			const viewPath = resolve(currentDir, '../ProdBatch6ControlPlaneView.vue');
			const source = readFileSync(viewPath, 'utf-8');

			expect(source).toContain('<script setup lang="ts">');
			expect(source).toContain('ProdBatch6ControlPlaneClient');
			expect(source).toContain('BATCH6_FEATURES');
			expect(source).toContain('data-test-id="prod-batch6-control-plane"');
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
