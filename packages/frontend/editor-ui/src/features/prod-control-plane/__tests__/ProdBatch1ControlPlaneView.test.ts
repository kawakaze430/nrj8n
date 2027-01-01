import { describe, expect, it, vi } from 'vitest';
import {
	BATCH1_FEATURE_ENDPOINTS,
	type Batch1FeatureSlug,
	type ControlPlaneRecord,
	type FetchFn,
	ProdBatch1Client,
} from '../prod-batch1-client';

const ALL_SLUGS: readonly Batch1FeatureSlug[] = [
	'r03-f01',
	'r03-f02',
	'r03-f03',
	'r03-f04',
	'r03-f05',
];

const SPOOFABLE_HEADERS: readonly string[] = [
	'x-tenant-id',
	'x-actor-id',
	'x-actor-roles',
	'x-actor-permissions',
];

function createJsonResponse(
	status: number,
	body: unknown,
	headers?: Record<string, string>,
): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			'Content-Type': 'application/json',
			...(headers ?? {}),
		},
	});
}

function getNormalizedHeaders(init?: RequestInit): Record<string, string> {
	const result: Record<string, string> = {};
	const raw = init?.headers;
	if (!raw) {
		return result;
	}
	if (raw instanceof Headers) {
		raw.forEach((value, key) => {
			result[key.toLowerCase()] = value;
		});
		return result;
	}
	if (Array.isArray(raw)) {
		for (const [key, value] of raw) {
			result[key.toLowerCase()] = value;
		}
		return result;
	}
	for (const [key, value] of Object.entries(raw)) {
		result[key.toLowerCase()] = value;
	}
	return result;
}

function assertNoSpoofableHeaders(headers: Readonly<Record<string, string>>): void {
	for (const forbidden of SPOOFABLE_HEADERS) {
		expect(headers[forbidden]).toBeUndefined();
	}
}

describe('ProdBatch1Client', () => {
	describe('authentication headers and zero spoofable headers', () => {
		it('sends X-N8N-API-KEY and zero spoofable headers across all 5 feature slugs', async () => {
			const calls: Array<{ url: string; headers: Record<string, string> }> = [];
			const mockFetch: FetchFn = vi.fn(async (input, init) => {
				calls.push({
					url: String(input),
					headers: getNormalizedHeaders(init),
				});
				return createJsonResponse(200, { data: [] });
			});

			const client = new ProdBatch1Client({
				baseUrl: 'https://control.nrj8n.internal',
				auth: { apiKey: 'n8n_live_api_key_123' },
				fetchFn: mockFetch,
			});

			for (const slug of ALL_SLUGS) {
				const res = await client.listRecords(slug);
				expect(res.ok).toBe(true);
				expect(res.status).toBe(200);
			}

			expect(calls).toHaveLength(ALL_SLUGS.length);
			for (const [index, slug] of ALL_SLUGS.entries()) {
				const call = calls[index];
				expect(call.url).toBe(`https://control.nrj8n.internal${BATCH1_FEATURE_ENDPOINTS[slug]}`);
				expect(call.headers['x-n8n-api-key']).toBe('n8n_live_api_key_123');
				expect(call.headers.authorization).toBeUndefined();
				assertNoSpoofableHeaders(call.headers);
			}
		});

		it('sends Authorization: Bearer token and zero spoofable headers across all 5 feature slugs', async () => {
			const calls: Array<{ url: string; headers: Record<string, string> }> = [];
			const mockFetch: FetchFn = vi.fn(async (input, init) => {
				calls.push({
					url: String(input),
					headers: getNormalizedHeaders(init),
				});
				return createJsonResponse(200, { data: [] });
			});

			const client = new ProdBatch1Client({
				auth: { bearerToken: 'jwt_real_token_abc' },
				fetchFn: mockFetch,
			});

			for (const slug of ALL_SLUGS) {
				const res = await client.listRecords(slug);
				expect(res.ok).toBe(true);
			}

			expect(calls).toHaveLength(ALL_SLUGS.length);
			for (const call of calls) {
				expect(call.headers.authorization).toBe('Bearer jwt_real_token_abc');
				expect(call.headers['x-n8n-api-key']).toBeUndefined();
				assertNoSpoofableHeaders(call.headers);
			}
		});
	});

	describe.each(ALL_SLUGS)('CRUD, error envelopes, and SSE for %s', (slug) => {
		const endpoint = BATCH1_FEATURE_ENDPOINTS[slug];

		it('handles Create (201) with Idempotency-Key and zero spoofable headers', async () => {
			const createdRecord: ControlPlaneRecord = {
				id: `${slug}-rec-1`,
				name: `record-${slug}`,
				status: 'active',
				version: 1,
				payload: { mode: 'durable' },
			};

			const mockFetch: FetchFn = vi.fn(async (input, init) => {
				expect(String(input)).toBe(endpoint);
				expect(init?.method).toBe('POST');
				const headers = getNormalizedHeaders(init);
				expect(headers['x-n8n-api-key']).toBe('key-create');
				expect(headers['idempotency-key']).toBe(`idem-${slug}-001`);
				assertNoSpoofableHeaders(headers);
				return createJsonResponse(201, { data: createdRecord });
			});

			const client = new ProdBatch1Client({
				auth: { apiKey: 'key-create' },
				fetchFn: mockFetch,
			});

			const result = await client.createRecord(slug, `idem-${slug}-001`, {
				name: `record-${slug}`,
				status: 'active',
				payload: { mode: 'durable' },
			});

			expect(result).toEqual({
				ok: true,
				status: 201,
				data: createdRecord,
			});
		});

		it('handles List (200)', async () => {
			const records: ControlPlaneRecord[] = [
				{
					id: `${slug}-rec-1`,
					name: `item-${slug}`,
					status: 'active',
					version: 1,
				},
			];

			const mockFetch: FetchFn = vi.fn(async (input, init) => {
				expect(String(input)).toBe(endpoint);
				expect(init?.method).toBe('GET');
				assertNoSpoofableHeaders(getNormalizedHeaders(init));
				return createJsonResponse(200, { data: records });
			});

			const client = new ProdBatch1Client({
				auth: { bearerToken: 'tok-list' },
				fetchFn: mockFetch,
			});

			const result = await client.listRecords(slug);

			expect(result).toEqual({
				ok: true,
				status: 200,
				data: records,
			});
		});

		it('handles Update (200) with optimistic version increment', async () => {
			const updatedRecord: ControlPlaneRecord = {
				id: `${slug}-rec-1`,
				name: `item-${slug}`,
				status: 'active',
				version: 2,
			};

			const mockFetch: FetchFn = vi.fn(async (input, init) => {
				expect(String(input)).toBe(`${endpoint}/${slug}-rec-1`);
				expect(init?.method).toBe('PATCH');
				expect(JSON.parse(String(init?.body))).toMatchObject({ version: 1 });
				assertNoSpoofableHeaders(getNormalizedHeaders(init));
				return createJsonResponse(200, { data: updatedRecord });
			});

			const client = new ProdBatch1Client({
				auth: { bearerToken: 'tok-update' },
				fetchFn: mockFetch,
			});

			const result = await client.updateRecord(slug, `${slug}-rec-1`, {
				version: 1,
				name: `item-${slug}`,
				status: 'active',
			});

			expect(result).toEqual({
				ok: true,
				status: 200,
				data: updatedRecord,
			});
		});

		it('handles Optimistic-Lock Conflict (409)', async () => {
			const mockFetch: FetchFn = vi.fn(async () =>
				createJsonResponse(409, {
					errorCode: 'OPTIMISTIC_LOCK_CONFLICT',
					errorMessage: 'Record version mismatch; reload and retry.',
				}),
			);

			const client = new ProdBatch1Client({
				auth: { apiKey: 'key-conflict' },
				fetchFn: mockFetch,
			});

			const result = await client.updateRecord(slug, `${slug}-rec-1`, {
				version: 2,
			});

			expect(result).toEqual({
				ok: false,
				status: 409,
				errorCode: 'OPTIMISTIC_LOCK_CONFLICT',
				errorMessage: 'Record version mismatch; reload and retry.',
			});
		});

		it('handles Rate Limit (429)', async () => {
			const mockFetch: FetchFn = vi.fn(async () =>
				createJsonResponse(429, {
					errorCode: 'RATE_LIMIT_EXCEEDED',
					errorMessage: 'Too many requests; retry after backoff.',
				}),
			);

			const client = new ProdBatch1Client({
				auth: { bearerToken: 'tok-ratelimit' },
				fetchFn: mockFetch,
			});

			const result = await client.listRecords(slug);

			expect(result).toEqual({
				ok: false,
				status: 429,
				errorCode: 'RATE_LIMIT_EXCEEDED',
				errorMessage: 'Too many requests; retry after backoff.',
			});
		});

		it('handles Unauthorized (401)', async () => {
			const mockFetch: FetchFn = vi.fn(async () =>
				createJsonResponse(401, {
					errorCode: 'UNAUTHORIZED',
					errorMessage: 'Missing or invalid authentication credentials.',
				}),
			);

			const client = new ProdBatch1Client({
				fetchFn: mockFetch,
			});

			const result = await client.listRecords(slug);

			expect(result).toEqual({
				ok: false,
				status: 401,
				errorCode: 'UNAUTHORIZED',
				errorMessage: 'Missing or invalid authentication credentials.',
			});
		});

		it('handles Degraded Fallback (degradedFallbackUsed: true)', async () => {
			const fallbackRecords: ControlPlaneRecord[] = [
				{
					id: `${slug}-fallback-1`,
					name: 'cached-snapshot',
					status: 'degraded',
					version: 1,
				},
			];

			const mockFetch: FetchFn = vi.fn(async () =>
				createJsonResponse(200, {
					data: fallbackRecords,
					degradedFallbackUsed: true,
				}),
			);

			const client = new ProdBatch1Client({
				auth: { apiKey: 'key-degraded' },
				fetchFn: mockFetch,
			});

			const result = await client.listRecords(slug);

			expect(result).toEqual({
				ok: true,
				status: 200,
				data: fallbackRecords,
				degradedFallbackUsed: true,
			});
		});

		it('handles Delete (200)', async () => {
			const mockFetch: FetchFn = vi.fn(async (input, init) => {
				expect(String(input)).toBe(`${endpoint}/${slug}-rec-1`);
				expect(init?.method).toBe('DELETE');
				assertNoSpoofableHeaders(getNormalizedHeaders(init));
				return createJsonResponse(200, {
					data: { id: `${slug}-rec-1`, deleted: true },
				});
			});

			const client = new ProdBatch1Client({
				auth: { apiKey: 'key-delete' },
				fetchFn: mockFetch,
			});

			const result = await client.deleteRecord(slug, `${slug}-rec-1`);

			expect(result).toEqual({
				ok: true,
				status: 200,
				data: { id: `${slug}-rec-1`, deleted: true },
			});
		});

		it('builds the SSE stream URL for the record', () => {
			const client = new ProdBatch1Client({
				baseUrl: 'https://control.nrj8n.internal/',
			});
			expect(client.getSseStreamUrl(slug, 'rec/42')).toBe(
				`https://control.nrj8n.internal${endpoint}/rec%2F42/stream`,
			);
		});
	});
});
