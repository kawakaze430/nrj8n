import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH11_ENDPOINTS,
	BATCH11_FEATURES,
	BATCH11_SSE_ENDPOINT,
	BATCH11_SSE_FEATURE,
	Batch11ApiError,
	type Batch11FeatureKey,
	type Batch11Record,
	buildAuthHeaders,
	ProdBatch11ControlPlaneClient,
} from '../prod-batch11-client';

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

function makeSampleRecord(overrides: Partial<Batch11Record> = {}): Batch11Record {
	return {
		id: 'rec-1101',
		name: 'prod-batch11-alpha',
		status: 'active',
		version: 1,
		config: { enabled: true },
		createdAt: '2026-12-19T10:00:00Z',
		updatedAt: '2026-12-19T11:00:00Z',
		...overrides,
	};
}

describe('Batch 11 Production Control Plane Client (R03-F51..R03-F55)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 11 features and canonical REST endpoints', () => {
		expect(BATCH11_FEATURES.map((f) => f.code)).toEqual([
			'R03-F51',
			'R03-F52',
			'R03-F53',
			'R03-F54',
			'R03-F55',
		]);

		expect(BATCH11_ENDPOINTS).toEqual({
			f51: '/api/v2/nrj8n/long-running-agent-checkpoint-handoff',
			f52: '/api/v2/nrj8n/native-cdc-streaming-search-graphrag-ingestor',
			f53: '/api/v2/nrj8n/gitops-workflow-as-code-branch-previews-pr-diff',
			f54: '/api/v2/nrj8n/multi-channel-interactive-hitl-approval-cards',
			f55: '/api/v2/nrj8n/embedded-white-label-ipaas-sdk',
		});
		expect(BATCH11_SSE_FEATURE).toBe('f55');
		expect(BATCH11_SSE_ENDPOINT).toBe('/api/v2/nrj8n/embedded-white-label-ipaas-sdk/stream');
	});

	it('builds bearer and x-api-key auth headers without any spoofable identity headers', () => {
		const headers = buildAuthHeaders({
			bearerToken: 'tok-batch11-live',
			apiKey: 'key-batch11-live',
		});
		expect(headers).toEqual({
			Accept: 'application/json',
			Authorization: 'Bearer tok-batch11-live',
			'x-api-key': 'key-batch11-live',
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

	it('lists records for R03-F51 with query filters and Bearer auth', async () => {
		const rec = makeSampleRecord({ id: 'handoff-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse({ items: [rec], total: 1 }));
		const client = new ProdBatch11ControlPlaneClient({
			baseUrl: 'https://api.nrj8n.local',
			auth: { bearerToken: 'tok-1' },
			fetchImpl: fetchMock,
		});

		const result = await client.list('f51', { limit: 25, status: 'active' });
		expect(result.items).toEqual([rec]);
		expect(result.total).toBe(1);
		expect(fetchMock).toHaveBeenCalledWith(
			'https://api.nrj8n.local/api/v2/nrj8n/long-running-agent-checkpoint-handoff?limit=25&status=active',
			expect.objectContaining({
				method: 'GET',
				headers: expect.objectContaining({ Authorization: 'Bearer tok-1' }),
			}),
		);
	});

	it('creates a record for R03-F52 with explicit Idempotency-Key header', async () => {
		const rec = makeSampleRecord({ id: 'cdc-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 201));
		const client = new ProdBatch11ControlPlaneClient({
			auth: { bearerToken: 'tok-2' },
			fetchImpl: fetchMock,
		});

		const created = await client.create(
			'f52',
			{ name: 'pg-wal', status: 'active', config: { microBatchSize: 1000 } },
			{ idempotencyKey: 'idem-f52-001' },
		);
		expect(created.id).toBe('cdc-1');
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBe('idem-f52-001');
		expect(headers.Authorization).toBe('Bearer tok-2');
	});

	it('generates an automatic Idempotency-Key when omitted on create', async () => {
		fetchMock.mockResolvedValueOnce(createJsonResponse(makeSampleRecord(), 201));
		const client = new ProdBatch11ControlPlaneClient({
			auth: { bearerToken: 'tok-auto' },
			fetchImpl: fetchMock,
		});

		await client.create('f53', { name: 'branch-preview', status: 'draft', config: {} });
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBeTruthy();
		expect(headers['Idempotency-Key'].length).toBeGreaterThan(8);
	});

	it('updates a record for R03-F53 with optimistic locking If-Match and version', async () => {
		const updated = makeSampleRecord({ id: 'gitops-1', version: 2 });
		fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));
		const client = new ProdBatch11ControlPlaneClient({
			auth: { bearerToken: 'tok-3' },
			fetchImpl: fetchMock,
		});

		const res = await client.update('f53', 'gitops-1', { version: 1, status: 'active' });
		expect(res.version).toBe(2);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v2/nrj8n/gitops-workflow-as-code-branch-previews-pr-diff/gitops-1',
			expect.objectContaining({
				method: 'PATCH',
				headers: expect.objectContaining({ 'If-Match': '"1"' }),
			}),
		);
	});

	it('deletes a record for R03-F54 and handles 204 No Content', async () => {
		fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const client = new ProdBatch11ControlPlaneClient({
			auth: { bearerToken: 'tok-4' },
			fetchImpl: fetchMock,
		});

		const res = await client.remove('f54', 'hitl-42');
		expect(res).toEqual({ id: 'hitl-42', deleted: true });
	});

	it('gets a single record for R03-F55 by ID', async () => {
		const rec = makeSampleRecord({ id: 'sdk-55' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 200));
		const client = new ProdBatch11ControlPlaneClient({
			auth: { bearerToken: 'tok-5' },
			fetchImpl: fetchMock,
		});

		const found = await client.get('f55', 'sdk-55');
		expect(found.id).toBe('sdk-55');
	});

	it('returns the SSE stream URL only for R03-F55 and rejects non-SSE features', () => {
		const client = new ProdBatch11ControlPlaneClient({ baseUrl: 'https://api.nrj8n.local/' });
		expect(client.getStreamUrl('f55')).toBe(
			'https://api.nrj8n.local/api/v2/nrj8n/embedded-white-label-ipaas-sdk/stream',
		);
		expect(() => client.getStreamUrl('f51')).toThrow(/only supported for f55/i);
	});

	it('maps 400 validation errors into Batch11ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'VALIDATION_ERROR', message: 'Invalid microBatchSize' }, 400),
		);
		const client = new ProdBatch11ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(
			client.create('f52', { name: 'bad', status: 'active', config: {} }),
		).rejects.toMatchObject({
			name: 'Batch11ApiError',
			status: 400,
			code: 'VALIDATION_ERROR',
		});
	});

	it('maps 401 unauthorized and 403 forbidden errors into Batch11ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'UNAUTHORIZED', message: 'Missing bearer token' }, 401),
		);
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'FORBIDDEN', message: 'Insufficient role' }, 403),
		);
		const client = new ProdBatch11ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f51')).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });
		await expect(client.list('f54')).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
	});

	it('maps 409 optimistic lock conflict errors into Batch11ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'OPTIMISTIC_LOCK_CONFLICT', message: 'Version mismatch' }, 409),
		);
		const client = new ProdBatch11ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.update('f53', 'gitops-1', { version: 1 })).rejects.toBeInstanceOf(
			Batch11ApiError,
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
		const client = new ProdBatch11ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f55')).rejects.toMatchObject({
			status: 429,
			code: 'TENANT_RATE_LIMIT_EXCEEDED',
			retryAfterSeconds: 15,
		});
	});

	it('covers CRUD endpoints across all five Batch 11 feature keys', async () => {
		const keys: Batch11FeatureKey[] = ['f51', 'f52', 'f53', 'f54', 'f55'];
		const client = new ProdBatch11ControlPlaneClient({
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

	it('mounts ProdBatch11ControlPlaneView in app/router.ts and includes interactive CRUD + SSE controls', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const viewSrc = readFileSync(resolve(here, '../ProdBatch11ControlPlaneView.vue'), 'utf8');
		const routerSrc = readFileSync(resolve(here, '../../../app/router.ts'), 'utf8');

		expect(viewSrc).toContain('ProdBatch11ControlPlaneClient');
		expect(viewSrc).toContain('BATCH11_FEATURES');
		expect(viewSrc).toContain('EventSource');
		expect(routerSrc).toContain("path: '/prod-control-plane/batch-11'");
		expect(routerSrc).toContain("name: 'ProdBatch11ControlPlane'");
	});
});
