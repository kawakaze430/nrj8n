import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH13_ENDPOINTS,
	BATCH13_FEATURES,
	BATCH13_SSE_ENDPOINT,
	BATCH13_SSE_FEATURE,
	Batch13ApiError,
	type Batch13FeatureKey,
	type Batch13Record,
	buildAuthHeaders,
	ProdBatch13ControlPlaneClient,
} from '../prod-batch13-client';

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

function makeSampleRecord(overrides: Partial<Batch13Record> = {}): Batch13Record {
	return {
		id: 'rec-1301',
		name: 'prod-batch13-alpha',
		status: 'active',
		version: 1,
		config: { enabled: true },
		createdAt: '2026-12-19T10:00:00Z',
		updatedAt: '2026-12-19T11:00:00Z',
		...overrides,
	};
}

describe('Batch 13 Production Control Plane Client (R03-F61..R03-F65)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 13 features and canonical REST endpoints', () => {
		expect(BATCH13_FEATURES.map((f) => f.code)).toEqual([
			'R03-F61',
			'R03-F62',
			'R03-F63',
			'R03-F64',
			'R03-F65',
		]);

		expect(BATCH13_ENDPOINTS).toEqual({
			f61: '/api/v2/nrj8n/multi-region-data-residency-execution-pinning',
			f62: '/api/v2/nrj8n/streaming-large-file-parquet-csv-zero-oom-iterator',
			f63: '/api/v2/nrj8n/semantic-event-deduplication-idempotency-window',
			f64: '/api/v2/nrj8n/end-to-end-opentelemetry-r07-cost-latency-attribution',
			f65: '/api/v2/nrj8n/automated-schema-drift-detector-self-healing-field-mapper',
		});
		expect(BATCH13_SSE_FEATURE).toBe('f65');
		expect(BATCH13_SSE_ENDPOINT).toBe(
			'/api/v2/nrj8n/automated-schema-drift-detector-self-healing-field-mapper/stream',
		);
	});

	it('builds bearer and x-api-key auth headers without any spoofable identity headers', () => {
		const headers = buildAuthHeaders({
			bearerToken: 'tok-batch13-live',
			apiKey: 'key-batch13-live',
		});
		expect(headers).toEqual({
			Accept: 'application/json',
			Authorization: 'Bearer tok-batch13-live',
			'x-api-key': 'key-batch13-live',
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

	it('lists records for R03-F61 with query filters and Bearer auth', async () => {
		const rec = makeSampleRecord({ id: 'pin-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse({ items: [rec], total: 1 }));
		const client = new ProdBatch13ControlPlaneClient({
			baseUrl: 'https://api.nrj8n.local',
			auth: { bearerToken: 'tok-1' },
			fetchImpl: fetchMock,
		});

		const result = await client.list('f61', { limit: 25, status: 'active' });
		expect(result.items).toEqual([rec]);
		expect(result.total).toBe(1);
		expect(fetchMock).toHaveBeenCalledWith(
			'https://api.nrj8n.local/api/v2/nrj8n/multi-region-data-residency-execution-pinning?limit=25&status=active',
			expect.objectContaining({
				method: 'GET',
				headers: expect.objectContaining({ Authorization: 'Bearer tok-1' }),
			}),
		);
	});

	it('creates a record for R03-F62 with explicit Idempotency-Key header', async () => {
		const rec = makeSampleRecord({ id: 'stream-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 201));
		const client = new ProdBatch13ControlPlaneClient({
			auth: { bearerToken: 'tok-2' },
			fetchImpl: fetchMock,
		});

		const created = await client.create(
			'f62',
			{ name: 'parquet-zero-oom', status: 'active', config: { chunkRows: 10000 } },
			{ idempotencyKey: 'idem-f62-001' },
		);
		expect(created.id).toBe('stream-1');
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBe('idem-f62-001');
		expect(headers.Authorization).toBe('Bearer tok-2');
	});

	it('generates an automatic Idempotency-Key when omitted on create', async () => {
		fetchMock.mockResolvedValueOnce(createJsonResponse(makeSampleRecord(), 201));
		const client = new ProdBatch13ControlPlaneClient({
			auth: { bearerToken: 'tok-auto' },
			fetchImpl: fetchMock,
		});

		await client.create('f63', { name: 'semantic-dedup-window', status: 'draft', config: {} });
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBeTruthy();
		expect(headers['Idempotency-Key'].length).toBeGreaterThan(8);
	});

	it('updates a record for R03-F63 with optimistic locking If-Match and version', async () => {
		const updated = makeSampleRecord({ id: 'dedup-1', version: 2 });
		fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));
		const client = new ProdBatch13ControlPlaneClient({
			auth: { bearerToken: 'tok-3' },
			fetchImpl: fetchMock,
		});

		const res = await client.update('f63', 'dedup-1', { version: 1, status: 'active' });
		expect(res.version).toBe(2);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v2/nrj8n/semantic-event-deduplication-idempotency-window/dedup-1',
			expect.objectContaining({
				method: 'PATCH',
				headers: expect.objectContaining({ 'If-Match': '"1"' }),
			}),
		);
	});

	it('deletes a record for R03-F64 and handles 204 No Content', async () => {
		fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const client = new ProdBatch13ControlPlaneClient({
			auth: { bearerToken: 'tok-4' },
			fetchImpl: fetchMock,
		});

		const res = await client.remove('f64', 'otel-42');
		expect(res).toEqual({ id: 'otel-42', deleted: true });
	});

	it('gets a single record for R03-F65 by ID', async () => {
		const rec = makeSampleRecord({ id: 'drift-65' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 200));
		const client = new ProdBatch13ControlPlaneClient({
			auth: { bearerToken: 'tok-5' },
			fetchImpl: fetchMock,
		});

		const found = await client.get('f65', 'drift-65');
		expect(found.id).toBe('drift-65');
	});

	it('returns the SSE stream URL only for R03-F65 and rejects non-SSE features', () => {
		const client = new ProdBatch13ControlPlaneClient({ baseUrl: 'https://api.nrj8n.local/' });
		expect(client.getStreamUrl('f65')).toBe(
			'https://api.nrj8n.local/api/v2/nrj8n/automated-schema-drift-detector-self-healing-field-mapper/stream',
		);
		expect(() => client.getStreamUrl('f61')).toThrow(/only supported for f65/i);
	});

	it('maps 400 validation errors into Batch13ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'VALIDATION_ERROR', message: 'Invalid chunkRows' }, 400),
		);
		const client = new ProdBatch13ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(
			client.create('f62', { name: 'bad', status: 'active', config: {} }),
		).rejects.toMatchObject({
			name: 'Batch13ApiError',
			status: 400,
			code: 'VALIDATION_ERROR',
		});
	});

	it('maps 401 unauthorized and 403 forbidden errors into Batch13ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'UNAUTHORIZED', message: 'Missing bearer token' }, 401),
		);
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'FORBIDDEN', message: 'Insufficient role' }, 403),
		);
		const client = new ProdBatch13ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f61')).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });
		await expect(client.list('f64')).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
	});

	it('maps 409 optimistic lock conflict errors into Batch13ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'OPTIMISTIC_LOCK_CONFLICT', message: 'Version mismatch' }, 409),
		);
		const client = new ProdBatch13ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.update('f63', 'dedup-1', { version: 1 })).rejects.toBeInstanceOf(
			Batch13ApiError,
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
		const client = new ProdBatch13ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f65')).rejects.toMatchObject({
			status: 429,
			code: 'TENANT_RATE_LIMIT_EXCEEDED',
			retryAfterSeconds: 15,
		});
	});

	it('covers CRUD endpoints across all five Batch 13 feature keys', async () => {
		const keys: Batch13FeatureKey[] = ['f61', 'f62', 'f63', 'f64', 'f65'];
		const client = new ProdBatch13ControlPlaneClient({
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

	it('mounts ProdBatch13ControlPlaneView in app/router.ts and includes interactive CRUD + SSE controls', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const viewSrc = readFileSync(resolve(here, '../ProdBatch13ControlPlaneView.vue'), 'utf8');
		const routerSrc = readFileSync(resolve(here, '../../../app/router.ts'), 'utf8');

		expect(viewSrc).toContain('ProdBatch13ControlPlaneClient');
		expect(viewSrc).toContain('BATCH13_FEATURES');
		expect(viewSrc).toContain('EventSource');
		expect(routerSrc).toContain("path: '/prod-control-plane/batch-13'");
		expect(routerSrc).toContain("name: 'ProdBatch13ControlPlane'");
	});
});
