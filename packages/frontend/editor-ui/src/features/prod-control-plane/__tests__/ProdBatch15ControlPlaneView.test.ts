import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH15_ENDPOINTS,
	BATCH15_FEATURES,
	BATCH15_SSE_ENDPOINT,
	BATCH15_SSE_FEATURE,
	Batch15ApiError,
	type Batch15FeatureKey,
	type Batch15Record,
	buildAuthHeaders,
	ProdBatch15ControlPlaneClient,
} from '../prod-batch15-client';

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

function makeSampleRecord(overrides: Partial<Batch15Record> = {}): Batch15Record {
	return {
		id: 'rec-1501',
		name: 'prod-batch15-alpha',
		status: 'active',
		version: 1,
		config: { enabled: true },
		createdAt: '2026-12-19T10:00:00Z',
		updatedAt: '2026-12-19T11:00:00Z',
		...overrides,
	};
}

describe('Batch 15 Production Control Plane Client (R03-F71..R03-F75)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 15 features and canonical REST endpoints', () => {
		expect(BATCH15_FEATURES.map((f) => f.code)).toEqual([
			'R03-F71',
			'R03-F72',
			'R03-F73',
			'R03-F74',
			'R03-F75',
		]);

		expect(BATCH15_ENDPOINTS).toEqual({
			f71: '/api/v2/nrj8n/webhook-mock-capture-contract-fuzzing-sandbox',
			f72: '/api/v2/nrj8n/real-time-backpressure-tenant-fair-share-queueing',
			f73: '/api/v2/nrj8n/automated-workflow-documentation-runbook-generator',
			f74: '/api/v2/nrj8n/bidirectional-erp-accounting-idempotent-ledger-sync-kit',
			f75: '/api/v2/nrj8n/visual-edge-function-trigger-sub20ms-webhook-responder',
		});
		expect(BATCH15_SSE_FEATURE).toBe('f75');
		expect(BATCH15_SSE_ENDPOINT).toBe(
			'/api/v2/nrj8n/visual-edge-function-trigger-sub20ms-webhook-responder/stream',
		);
	});

	it('builds bearer and x-api-key auth headers without any spoofable identity headers', () => {
		const headers = buildAuthHeaders({
			bearerToken: 'tok-batch15-live',
			apiKey: 'key-batch15-live',
		});
		expect(headers).toEqual({
			Accept: 'application/json',
			Authorization: 'Bearer tok-batch15-live',
			'x-api-key': 'key-batch15-live',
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

	it('lists records for R03-F71 with query filters and Bearer auth', async () => {
		const rec = makeSampleRecord({ id: 'fuzz-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse({ items: [rec], total: 1 }));
		const client = new ProdBatch15ControlPlaneClient({
			baseUrl: 'https://api.nrj8n.local',
			auth: { bearerToken: 'tok-1' },
			fetchImpl: fetchMock,
		});

		const result = await client.list('f71', { limit: 25, status: 'active' });
		expect(result.items).toEqual([rec]);
		expect(result.total).toBe(1);
		expect(fetchMock).toHaveBeenCalledWith(
			'https://api.nrj8n.local/api/v2/nrj8n/webhook-mock-capture-contract-fuzzing-sandbox?limit=25&status=active',
			expect.objectContaining({
				method: 'GET',
				headers: expect.objectContaining({ Authorization: 'Bearer tok-1' }),
			}),
		);
	});

	it('creates a record for R03-F72 with explicit Idempotency-Key header', async () => {
		const rec = makeSampleRecord({ id: 'queue-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 201));
		const client = new ProdBatch15ControlPlaneClient({
			auth: { bearerToken: 'tok-2' },
			fetchImpl: fetchMock,
		});

		const created = await client.create(
			'f72',
			{ name: 'fair-share-policy', status: 'active', config: { maxInFlight: 100 } },
			{ idempotencyKey: 'idem-f72-001' },
		);
		expect(created.id).toBe('queue-1');
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBe('idem-f72-001');
		expect(headers.Authorization).toBe('Bearer tok-2');
	});

	it('generates an automatic Idempotency-Key when omitted on create', async () => {
		fetchMock.mockResolvedValueOnce(createJsonResponse(makeSampleRecord(), 201));
		const client = new ProdBatch15ControlPlaneClient({
			auth: { bearerToken: 'tok-auto' },
			fetchImpl: fetchMock,
		});

		await client.create('f73', { name: 'runbook-generator', status: 'draft', config: {} });
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBeTruthy();
		expect(headers['Idempotency-Key'].length).toBeGreaterThan(8);
	});

	it('updates a record for R03-F73 with optimistic locking If-Match and version', async () => {
		const updated = makeSampleRecord({ id: 'runbook-1', version: 2 });
		fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));
		const client = new ProdBatch15ControlPlaneClient({
			auth: { bearerToken: 'tok-3' },
			fetchImpl: fetchMock,
		});

		const res = await client.update('f73', 'runbook-1', { version: 1, status: 'active' });
		expect(res.version).toBe(2);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v2/nrj8n/automated-workflow-documentation-runbook-generator/runbook-1',
			expect.objectContaining({
				method: 'PATCH',
				headers: expect.objectContaining({ 'If-Match': '"1"' }),
			}),
		);
	});

	it('deletes a record for R03-F74 and handles 204 No Content', async () => {
		fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const client = new ProdBatch15ControlPlaneClient({
			auth: { bearerToken: 'tok-4' },
			fetchImpl: fetchMock,
		});

		const res = await client.remove('f74', 'erp-sync-42');
		expect(res).toEqual({ id: 'erp-sync-42', deleted: true });
	});

	it('gets a single record for R03-F75 by ID', async () => {
		const rec = makeSampleRecord({ id: 'edge-75' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 200));
		const client = new ProdBatch15ControlPlaneClient({
			auth: { bearerToken: 'tok-5' },
			fetchImpl: fetchMock,
		});

		const found = await client.get('f75', 'edge-75');
		expect(found.id).toBe('edge-75');
	});

	it('returns the SSE stream URL only for R03-F75 and rejects non-SSE features', () => {
		const client = new ProdBatch15ControlPlaneClient({ baseUrl: 'https://api.nrj8n.local/' });
		expect(client.getStreamUrl('f75')).toBe(
			'https://api.nrj8n.local/api/v2/nrj8n/visual-edge-function-trigger-sub20ms-webhook-responder/stream',
		);
		expect(() => client.getStreamUrl('f71')).toThrow(/only supported for f75/i);
	});

	it('maps 400 validation errors into Batch15ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'VALIDATION_ERROR', message: 'Invalid fuzz schema' }, 400),
		);
		const client = new ProdBatch15ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(
			client.create('f71', { name: 'bad', status: 'active', config: {} }),
		).rejects.toMatchObject({
			name: 'Batch15ApiError',
			status: 400,
			code: 'VALIDATION_ERROR',
		});
	});

	it('maps 401 unauthorized and 403 forbidden errors into Batch15ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'UNAUTHORIZED', message: 'Missing bearer token' }, 401),
		);
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'FORBIDDEN', message: 'Insufficient role' }, 403),
		);
		const client = new ProdBatch15ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f71')).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });
		await expect(client.list('f74')).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
	});

	it('maps 409 optimistic lock conflict errors into Batch15ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'OPTIMISTIC_LOCK_CONFLICT', message: 'Version mismatch' }, 409),
		);
		const client = new ProdBatch15ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.update('f73', 'runbook-1', { version: 1 })).rejects.toBeInstanceOf(
			Batch15ApiError,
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
		const client = new ProdBatch15ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f75')).rejects.toMatchObject({
			status: 429,
			code: 'TENANT_RATE_LIMIT_EXCEEDED',
			retryAfterSeconds: 15,
		});
	});

	it('covers CRUD endpoints across all five Batch 15 feature keys', async () => {
		const keys: Batch15FeatureKey[] = ['f71', 'f72', 'f73', 'f74', 'f75'];
		const client = new ProdBatch15ControlPlaneClient({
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

	it('mounts ProdBatch15ControlPlaneView in app/router.ts and includes interactive CRUD + SSE controls', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const clientSrc = readFileSync(resolve(here, '../prod-batch15-client.ts'), 'utf8');
		const viewSrc = readFileSync(resolve(here, '../ProdBatch15ControlPlaneView.vue'), 'utf8');
		const routerSrc = readFileSync(resolve(here, '../../../app/router.ts'), 'utf8');

		expect(viewSrc).toContain('ProdBatch15ControlPlaneClient');
		expect(viewSrc).toContain('BATCH15_FEATURES');
		expect(viewSrc).toContain('EventSource');
		for (const spoof of SPOOFED_IDENTITY_HEADERS) {
			expect(clientSrc.toLowerCase()).not.toContain(spoof);
			expect(viewSrc.toLowerCase()).not.toContain(spoof);
		}
		expect(routerSrc).toContain("path: '/prod-control-plane/batch-15'");
		expect(routerSrc).toContain("name: 'ProdBatch15ControlPlane'");
	});
});
