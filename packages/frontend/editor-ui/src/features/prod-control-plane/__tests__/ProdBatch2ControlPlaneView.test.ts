import { describe, expect, it, vi } from 'vitest';
import {
	BATCH2_ENDPOINTS,
	type Batch2FeatureSlug,
	type ControlPlaneRecord,
	type FetchLike,
	FORBIDDEN_SPOOFABLE_HEADERS,
	ProdBatch2Client,
} from '../prod-batch2-client';

const ALL_BATCH2_SLUGS: readonly Batch2FeatureSlug[] = [
	'r03-f06',
	'r03-f07',
	'r03-f08',
	'r03-f09',
	'r03-f10',
];

function createJsonResponse(
	status: number,
	body: unknown,
	extraHeaders: Record<string, string> = {},
): Response {
	return new Response(body === undefined ? null : JSON.stringify(body), {
		status,
		headers: {
			'Content-Type': 'application/json',
			...extraHeaders,
		},
	});
}

function getHeaderMap(init: RequestInit | undefined): Record<string, string> {
	const result: Record<string, string> = {};
	const headers = init?.headers;
	if (!headers) {
		return result;
	}
	if (headers instanceof Headers) {
		headers.forEach((value, key) => {
			result[key.toLowerCase()] = value;
		});
		return result;
	}
	if (Array.isArray(headers)) {
		for (const [key, value] of headers) {
			result[key.toLowerCase()] = value;
		}
		return result;
	}
	for (const [key, value] of Object.entries(headers)) {
		if (value !== undefined) {
			result[key.toLowerCase()] = value;
		}
	}
	return result;
}

function assertNoSpoofableHeaders(headers: Record<string, string>): void {
	for (const forbidden of FORBIDDEN_SPOOFABLE_HEADERS) {
		expect(headers[forbidden]).toBeUndefined();
	}
}

describe('ProdBatch2Client', () => {
	it('maps all 5 Batch 2 slugs to their dedicated endpoints and SSE stream URLs', () => {
		const client = new ProdBatch2Client({ baseUrl: 'https://control.nrj8n.local/' });

		expect(client.getEndpoint('r03-f06')).toBe(
			'https://control.nrj8n.local/api/v2/nrj8n/queue-mode-worker-autoscaling',
		);
		expect(client.getEndpoint('r03-f07')).toBe(
			'https://control.nrj8n.local/api/v2/nrj8n/credential-vault-oauth-broker',
		);
		expect(client.getEndpoint('r03-f08')).toBe(
			'https://control.nrj8n.local/api/v2/nrj8n/replay-dead-letter-debugger',
		);
		expect(client.getEndpoint('r03-f09')).toBe(
			'https://control.nrj8n.local/api/v2/nrj8n/r22-authzed-rebac-tenant-isolation',
		);
		expect(client.getEndpoint('r03-f10')).toBe(
			'https://control.nrj8n.local/api/v2/nrj8n/r38-unified-ai-router-dlp-guardrails',
		);

		for (const slug of ALL_BATCH2_SLUGS) {
			expect(client.getSseStreamUrl(slug)).toBe(
				`https://control.nrj8n.local${BATCH2_ENDPOINTS[slug]}/events`,
			);
			expect(client.getSseStreamUrl(slug, { since: 'evt-42', recordId: 'rec-1' })).toBe(
				`https://control.nrj8n.local${BATCH2_ENDPOINTS[slug]}/events?since=evt-42&recordId=rec-1`,
			);
		}
	});

	it('sends Authorization Bearer token and never sends spoofable headers across CRUD operations', async () => {
		const fetchMock = vi.fn<FetchLike>(async (_url, init) => {
			const method = init?.method ?? 'GET';
			if (method === 'POST') {
				return createJsonResponse(201, {
					id: 'rec-1',
					name: 'policy-a',
					status: 'active',
					version: 1,
					config: {},
				});
			}
			if (method === 'PATCH') {
				return createJsonResponse(200, {
					id: 'rec-1',
					name: 'policy-a-updated',
					status: 'paused',
					version: 2,
					config: {},
				});
			}
			if (method === 'DELETE') {
				return createJsonResponse(200, { id: 'rec-1', deleted: true });
			}
			return createJsonResponse(200, { items: [] });
		});

		const client = new ProdBatch2Client({
			auth: { bearerToken: 'real-jwt-token' },
			fetchFn: fetchMock,
		});

		await client.listRecords('r03-f06');
		await client.createRecord('r03-f07', { name: 'policy-a' }, 'idem-key-123');
		await client.updateRecord('r03-f08', 'rec-1', { name: 'policy-a-updated', expectedVersion: 1 });
		await client.deleteRecord('r03-f09', 'rec-1');

		expect(fetchMock).toHaveBeenCalledTimes(4);
		for (const [, init] of fetchMock.mock.calls) {
			const headers = getHeaderMap(init);
			expect(headers.authorization).toBe('Bearer real-jwt-token');
			expect(headers['x-n8n-api-key']).toBeUndefined();
			assertNoSpoofableHeaders(headers);
		}

		const createHeaders = getHeaderMap(fetchMock.mock.calls[1][1]);
		expect(createHeaders['idempotency-key']).toBe('idem-key-123');

		const updateHeaders = getHeaderMap(fetchMock.mock.calls[2][1]);
		expect(updateHeaders['if-match']).toBe('"1"');
	});

	it('sends X-N8N-API-KEY when configured with an API key and omits spoofable headers', async () => {
		const fetchMock = vi.fn<FetchLike>(async () => createJsonResponse(200, { items: [] }));
		const client = new ProdBatch2Client({
			auth: { apiKey: 'n8n_api_live_key' },
			fetchFn: fetchMock,
		});

		const result = await client.listRecords('r03-f10');
		expect(result.ok).toBe(true);
		expect(result.status).toBe(200);

		const headers = getHeaderMap(fetchMock.mock.calls[0][1]);
		expect(headers['x-n8n-api-key']).toBe('n8n_api_live_key');
		expect(headers.authorization).toBeUndefined();
		assertNoSpoofableHeaders(headers);
	});

	describe.each(ALL_BATCH2_SLUGS)('CRUD and status flows for %s', (slug) => {
		it('handles 201 create with Idempotency-Key and 200 list/update/delete', async () => {
			const createdRecord: ControlPlaneRecord = {
				id: `${slug}-rec-1`,
				name: `${slug}-policy`,
				status: 'active',
				version: 1,
				config: { enabled: true },
			};
			const updatedRecord: ControlPlaneRecord = {
				...createdRecord,
				status: 'paused',
				version: 2,
			};

			const fetchMock = vi.fn<FetchLike>(async (input, init) => {
				const url = String(input);
				const method = init?.method ?? 'GET';
				if (method === 'POST') {
					expect(url).toBe(BATCH2_ENDPOINTS[slug]);
					return createJsonResponse(201, createdRecord);
				}
				if (method === 'GET') {
					expect(url).toBe(BATCH2_ENDPOINTS[slug]);
					return createJsonResponse(200, { items: [createdRecord] });
				}
				if (method === 'PATCH') {
					expect(url).toBe(`${BATCH2_ENDPOINTS[slug]}/${createdRecord.id}`);
					return createJsonResponse(200, updatedRecord);
				}
				expect(method).toBe('DELETE');
				expect(url).toBe(`${BATCH2_ENDPOINTS[slug]}/${createdRecord.id}`);
				return createJsonResponse(200, { id: createdRecord.id, deleted: true });
			});

			const client = new ProdBatch2Client({
				auth: { bearerToken: 'token-abc' },
				fetchFn: fetchMock,
			});

			const createRes = await client.createRecord(
				slug,
				{ name: createdRecord.name, config: { enabled: true } },
				`idem-${slug}`,
			);
			expect(createRes).toEqual({
				ok: true,
				status: 201,
				data: createdRecord,
				degradedFallbackUsed: false,
			});

			const listRes = await client.listRecords(slug);
			expect(listRes).toEqual({
				ok: true,
				status: 200,
				data: [createdRecord],
				degradedFallbackUsed: false,
			});

			const updateRes = await client.updateRecord(slug, createdRecord.id, {
				status: 'paused',
				expectedVersion: 1,
			});
			expect(updateRes).toEqual({
				ok: true,
				status: 200,
				data: updatedRecord,
				degradedFallbackUsed: false,
			});

			const deleteRes = await client.deleteRecord(slug, createdRecord.id);
			expect(deleteRes).toEqual({
				ok: true,
				status: 200,
				data: { id: createdRecord.id, deleted: true },
				degradedFallbackUsed: false,
			});
		});

		it('normalizes 401, 403, 409, and 429 error responses', async () => {
			const errorCases: Array<{
				status: number;
				errorCode: string;
				errorMessage: string;
			}> = [
				{ status: 401, errorCode: 'UNAUTHORIZED', errorMessage: 'Missing or invalid token' },
				{ status: 403, errorCode: 'FORBIDDEN', errorMessage: 'Insufficient permissions' },
				{ status: 409, errorCode: 'VERSION_CONFLICT', errorMessage: 'Optimistic lock mismatch' },
				{ status: 429, errorCode: 'RATE_LIMITED', errorMessage: 'Rate limit exceeded' },
			];

			for (const testCase of errorCases) {
				const fetchMock = vi.fn<FetchLike>(async () =>
					createJsonResponse(testCase.status, {
						errorCode: testCase.errorCode,
						errorMessage: testCase.errorMessage,
					}),
				);
				const client = new ProdBatch2Client({
					auth: { bearerToken: 'token-abc' },
					fetchFn: fetchMock,
				});

				const result =
					testCase.status === 409
						? await client.updateRecord(slug, 'rec-conflict', {
								name: 'stale',
								expectedVersion: 1,
							})
						: await client.listRecords(slug);

				expect(result).toEqual({
					ok: false,
					status: testCase.status,
					errorCode: testCase.errorCode,
					errorMessage: testCase.errorMessage,
					degradedFallbackUsed: false,
				});
			}
		});

		it('surfaces degradedFallbackUsed when indicated by response header or body', async () => {
			const headerFetchMock = vi.fn<FetchLike>(async () =>
				createJsonResponse(200, { items: [] }, { 'X-Degraded-Fallback': 'true' }),
			);
			const headerClient = new ProdBatch2Client({
				auth: { apiKey: 'key-123' },
				fetchFn: headerFetchMock,
			});
			const headerResult = await headerClient.listRecords(slug);
			expect(headerResult.ok).toBe(true);
			expect(headerResult.status).toBe(200);
			expect(headerResult.degradedFallbackUsed).toBe(true);

			const bodyFetchMock = vi.fn<FetchLike>(async () =>
				createJsonResponse(200, {
					items: [],
					degradedFallbackUsed: true,
				}),
			);
			const bodyClient = new ProdBatch2Client({
				auth: { apiKey: 'key-123' },
				fetchFn: bodyFetchMock,
			});
			const bodyResult = await bodyClient.listRecords(slug);
			expect(bodyResult.ok).toBe(true);
			expect(bodyResult.status).toBe(200);
			expect(bodyResult.degradedFallbackUsed).toBe(true);
		});
	});
});
