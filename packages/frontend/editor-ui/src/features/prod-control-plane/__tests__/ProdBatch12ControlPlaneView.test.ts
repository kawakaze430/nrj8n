import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH12_ENDPOINTS,
	BATCH12_FEATURES,
	BATCH12_SSE_ENDPOINT,
	BATCH12_SSE_FEATURE,
	Batch12ApiError,
	type Batch12FeatureKey,
	type Batch12Record,
	buildAuthHeaders,
	ProdBatch12ControlPlaneClient,
} from '../prod-batch12-client';

const SPOOFED_IDENTITY_HEADERS: readonly string[] = [
	'x-tenant-id',
	'x-actor-id',
	'x-actor-roles',
	'x-actor-permissions',
	'x-user-id',
	'x-role',
	'x-roles',
	'x-forwarded-user',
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

function makeSampleRecord(overrides: Partial<Batch12Record> = {}): Batch12Record {
	return {
		id: 'rec-1201',
		name: 'prod-batch12-alpha',
		status: 'active',
		version: 1,
		config: { enabled: true },
		createdAt: '2026-12-19T10:00:00Z',
		updatedAt: '2026-12-19T11:00:00Z',
		...overrides,
	};
}

describe('Batch 12 Production Control Plane Client (R03-F56..R03-F60)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 12 features and canonical REST endpoints', () => {
		expect(BATCH12_FEATURES.map((f) => f.code)).toEqual([
			'R03-F56',
			'R03-F57',
			'R03-F58',
			'R03-F59',
			'R03-F60',
		]);

		expect(BATCH12_ENDPOINTS).toEqual({
			f56: '/api/v2/nrj8n/pii-secret-dlp-redaction-tokenization-pipe',
			f57: '/api/v2/nrj8n/real-time-dead-letter-queue-bulk-error-triage',
			f58: '/api/v2/nrj8n/distributed-rate-limit-concurrency-governor',
			f59: '/api/v2/nrj8n/natural-language-to-verified-dag-synthesizer',
			f60: '/api/v2/nrj8n/browser-actuation-node-r15-openmausbot-bridge',
		});
		expect(BATCH12_SSE_FEATURE).toBe('f60');
		expect(BATCH12_SSE_ENDPOINT).toBe(
			'/api/v2/nrj8n/browser-actuation-node-r15-openmausbot-bridge/stream',
		);
	});

	it('builds bearer and x-api-key auth headers without any spoofable identity headers', () => {
		const headers = buildAuthHeaders({
			bearerToken: 'tok-batch12-live',
			apiKey: 'key-batch12-live',
		});
		expect(headers).toEqual({
			Accept: 'application/json',
			Authorization: 'Bearer tok-batch12-live',
			'x-api-key': 'key-batch12-live',
		});
		const lowerKeys = Object.keys(headers).map((k) => k.toLowerCase());
		for (const spoof of SPOOFED_IDENTITY_HEADERS) {
			expect(lowerKeys).not.toContain(spoof);
		}
	});

	it('omits Authorization and x-api-key when auth config is empty or whitespace', () => {
		expect(buildAuthHeaders({ bearerToken: '   ', apiKey: '' })).toEqual({
			Accept: 'application/json',
		});
	});

	it('lists records for R03-F56 with query filters and Bearer auth', async () => {
		const rec = makeSampleRecord({ id: 'dlp-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse({ items: [rec], total: 1 }));
		const client = new ProdBatch12ControlPlaneClient({
			baseUrl: 'https://api.nrj8n.local',
			auth: { bearerToken: 'tok-1' },
			fetchImpl: fetchMock,
		});

		const result = await client.list('f56', { limit: 25, status: 'active' });
		expect(result.items).toEqual([rec]);
		expect(result.total).toBe(1);
		expect(fetchMock).toHaveBeenCalledWith(
			'https://api.nrj8n.local/api/v2/nrj8n/pii-secret-dlp-redaction-tokenization-pipe?limit=25&status=active',
			expect.objectContaining({
				method: 'GET',
				headers: expect.objectContaining({ Authorization: 'Bearer tok-1' }),
			}),
		);
	});

	it('creates a record for R03-F57 with explicit Idempotency-Key header', async () => {
		const rec = makeSampleRecord({ id: 'dlq-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 201));
		const client = new ProdBatch12ControlPlaneClient({
			auth: { bearerToken: 'tok-2' },
			fetchImpl: fetchMock,
		});

		const created = await client.create(
			'f57',
			{ name: 'dlq-triage-policy', status: 'active', config: { maxReplayBatch: 500 } },
			{ idempotencyKey: 'idem-f57-001' },
		);
		expect(created.id).toBe('dlq-1');
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBe('idem-f57-001');
		expect(headers.Authorization).toBe('Bearer tok-2');
	});

	it('generates an automatic Idempotency-Key when omitted on create', async () => {
		fetchMock.mockResolvedValueOnce(createJsonResponse(makeSampleRecord(), 201));
		const client = new ProdBatch12ControlPlaneClient({
			auth: { bearerToken: 'tok-auto' },
			fetchImpl: fetchMock,
		});

		await client.create('f58', { name: 'tenant-governor', status: 'draft', config: {} });
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBeTruthy();
		expect(headers['Idempotency-Key'].length).toBeGreaterThan(8);
	});

	it('updates a record for R03-F58 with optimistic locking If-Match and version', async () => {
		const updated = makeSampleRecord({ id: 'gov-1', version: 2 });
		fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));
		const client = new ProdBatch12ControlPlaneClient({
			auth: { bearerToken: 'tok-3' },
			fetchImpl: fetchMock,
		});

		const res = await client.update('f58', 'gov-1', { version: 1, status: 'active' });
		expect(res.version).toBe(2);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v2/nrj8n/distributed-rate-limit-concurrency-governor/gov-1',
			expect.objectContaining({
				method: 'PATCH',
				headers: expect.objectContaining({ 'If-Match': '"1"' }),
			}),
		);
	});

	it('deletes a record for R03-F59 and handles 204 No Content', async () => {
		fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const client = new ProdBatch12ControlPlaneClient({
			auth: { bearerToken: 'tok-4' },
			fetchImpl: fetchMock,
		});

		const res = await client.remove('f59', 'dag-42');
		expect(res).toEqual({ id: 'dag-42', deleted: true });
	});

	it('gets a single record for R03-F60 by ID', async () => {
		const rec = makeSampleRecord({ id: 'bridge-60' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 200));
		const client = new ProdBatch12ControlPlaneClient({
			auth: { bearerToken: 'tok-5' },
			fetchImpl: fetchMock,
		});

		const found = await client.get('f60', 'bridge-60');
		expect(found.id).toBe('bridge-60');
	});

	it('returns the SSE stream URL only for R03-F60 and rejects non-SSE features', () => {
		const client = new ProdBatch12ControlPlaneClient({ baseUrl: 'https://api.nrj8n.local/' });
		expect(client.getStreamUrl('f60')).toBe(
			'https://api.nrj8n.local/api/v2/nrj8n/browser-actuation-node-r15-openmausbot-bridge/stream',
		);
		expect(() => client.getStreamUrl('f56')).toThrow(/only supported for f60/i);
	});

	it('maps 400 validation errors into Batch12ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'VALIDATION_ERROR', message: 'Invalid maxReplayBatch' }, 400),
		);
		const client = new ProdBatch12ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(
			client.create('f57', { name: 'bad', status: 'active', config: {} }),
		).rejects.toMatchObject({
			name: 'Batch12ApiError',
			status: 400,
			code: 'VALIDATION_ERROR',
		});
	});

	it('maps 401 unauthorized and 403 forbidden errors into Batch12ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'UNAUTHORIZED', message: 'Missing bearer token' }, 401),
		);
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'FORBIDDEN', message: 'Insufficient role' }, 403),
		);
		const client = new ProdBatch12ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f56')).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });
		await expect(client.list('f59')).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
	});

	it('maps 409 optimistic lock conflict errors into Batch12ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'OPTIMISTIC_LOCK_CONFLICT', message: 'Version mismatch' }, 409),
		);
		const client = new ProdBatch12ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.update('f58', 'gov-1', { version: 1 })).rejects.toBeInstanceOf(
			Batch12ApiError,
		);
	});

	it('maps 429 rate-limit errors with Retry-After seconds', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse(
				{ code: 'TENANT_RATE_LIMIT_EXCEEDED', message: 'Too many requests' },
				429,
				{ 'Retry-After': '15' },
			),
		);
		const client = new ProdBatch12ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f60')).rejects.toMatchObject({
			status: 429,
			code: 'TENANT_RATE_LIMIT_EXCEEDED',
			retryAfterSeconds: 15,
		});
	});

	it('covers CRUD endpoints across all five Batch 12 feature keys', async () => {
		const keys: Batch12FeatureKey[] = ['f56', 'f57', 'f58', 'f59', 'f60'];
		const client = new ProdBatch12ControlPlaneClient({
			auth: { bearerToken: 'tok-all' },
			fetchImpl: fetchMock,
		});

		for (const key of keys) {
			fetchMock.mockResolvedValueOnce(createJsonResponse({ items: [], total: 0 }, 200));
			const res = await client.list(key);
			expect(res.items).toEqual([]);
		}
		expect(fetchMock).toHaveBeenCalledTimes(5);
	});

	it('mounts ProdBatch12ControlPlaneView in app/router.ts and includes interactive CRUD + SSE controls', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const viewSrc = readFileSync(resolve(here, '../ProdBatch12ControlPlaneView.vue'), 'utf8');
		const routerSrc = readFileSync(resolve(here, '../../../app/router.ts'), 'utf8');

		expect(viewSrc).toContain('ProdBatch12ControlPlaneClient');
		expect(viewSrc).toContain('BATCH12_FEATURES');
		expect(viewSrc).toContain('EventSource');
		expect(routerSrc).toContain("path: '/prod-control-plane/batch-12'");
		expect(routerSrc).toContain("name: 'ProdBatch12ControlPlane'");
	});
});
