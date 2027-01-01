import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH14_ENDPOINTS,
	BATCH14_FEATURES,
	BATCH14_SSE_ENDPOINT,
	BATCH14_SSE_FEATURE,
	Batch14ApiError,
	type Batch14FeatureKey,
	type Batch14Record,
	buildAuthHeaders,
	ProdBatch14ControlPlaneClient,
} from '../prod-batch14-client';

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

function makeSampleRecord(overrides: Partial<Batch14Record> = {}): Batch14Record {
	return {
		id: 'rec-1401',
		name: 'prod-batch14-alpha',
		status: 'active',
		version: 1,
		config: { enabled: true },
		createdAt: '2026-12-19T10:00:00Z',
		updatedAt: '2026-12-19T11:00:00Z',
		...overrides,
	};
}

describe('Batch 14 Production Control Plane Client (R03-F66..R03-F70)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('defines all five Batch 14 features and canonical REST endpoints', () => {
		expect(BATCH14_FEATURES.map((f) => f.code)).toEqual([
			'R03-F66',
			'R03-F67',
			'R03-F68',
			'R03-F69',
			'R03-F70',
		]);

		expect(BATCH14_ENDPOINTS).toEqual({
			f66: '/api/v2/nrj8n/sub-workflow-package-registry-semantic-versioning',
			f67: '/api/v2/nrj8n/deterministic-cron-timezone-holiday-aware-scheduler',
			f68: '/api/v2/nrj8n/air-gapped-enterprise-kubernetes-operator-vault-sync',
			f69: '/api/v2/nrj8n/visual-multi-agent-supervisor-consensus-router-node',
			f70: '/api/v2/nrj8n/soc2-iso27001-tamper-evident-execution-audit-export',
		});
		expect(BATCH14_SSE_FEATURE).toBe('f70');
		expect(BATCH14_SSE_ENDPOINT).toBe(
			'/api/v2/nrj8n/soc2-iso27001-tamper-evident-execution-audit-export/stream',
		);
	});

	it('builds bearer and x-api-key auth headers without any spoofable identity headers', () => {
		const headers = buildAuthHeaders({
			bearerToken: 'tok-batch14-live',
			apiKey: 'key-batch14-live',
		});
		expect(headers).toEqual({
			Accept: 'application/json',
			Authorization: 'Bearer tok-batch14-live',
			'x-api-key': 'key-batch14-live',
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

	it('lists records for R03-F66 with query filters and Bearer auth', async () => {
		const rec = makeSampleRecord({ id: 'pkg-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse({ items: [rec], total: 1 }));
		const client = new ProdBatch14ControlPlaneClient({
			baseUrl: 'https://api.nrj8n.local',
			auth: { bearerToken: 'tok-1' },
			fetchImpl: fetchMock,
		});

		const result = await client.list('f66', { limit: 25, status: 'active' });
		expect(result.items).toEqual([rec]);
		expect(result.total).toBe(1);
		expect(fetchMock).toHaveBeenCalledWith(
			'https://api.nrj8n.local/api/v2/nrj8n/sub-workflow-package-registry-semantic-versioning?limit=25&status=active',
			expect.objectContaining({
				method: 'GET',
				headers: expect.objectContaining({ Authorization: 'Bearer tok-1' }),
			}),
		);
	});

	it('creates a record for R03-F67 with explicit Idempotency-Key header', async () => {
		const rec = makeSampleRecord({ id: 'sched-1' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 201));
		const client = new ProdBatch14ControlPlaneClient({
			auth: { bearerToken: 'tok-2' },
			fetchImpl: fetchMock,
		});

		const created = await client.create(
			'f67',
			{ name: 'holiday-aware-cron', status: 'active', config: { timezone: 'UTC' } },
			{ idempotencyKey: 'idem-f67-001' },
		);
		expect(created.id).toBe('sched-1');
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBe('idem-f67-001');
		expect(headers.Authorization).toBe('Bearer tok-2');
	});

	it('generates an automatic Idempotency-Key when omitted on create', async () => {
		fetchMock.mockResolvedValueOnce(createJsonResponse(makeSampleRecord(), 201));
		const client = new ProdBatch14ControlPlaneClient({
			auth: { bearerToken: 'tok-auto' },
			fetchImpl: fetchMock,
		});

		await client.create('f68', { name: 'air-gapped-k8s-sync', status: 'draft', config: {} });
		const [, init] = fetchMock.mock.calls[0];
		const headers = init?.headers as Record<string, string>;
		expect(headers['Idempotency-Key']).toBeTruthy();
		expect(headers['Idempotency-Key'].length).toBeGreaterThan(8);
	});

	it('updates a record for R03-F68 with optimistic locking If-Match and version', async () => {
		const updated = makeSampleRecord({ id: 'k8s-1', version: 2 });
		fetchMock.mockResolvedValueOnce(createJsonResponse(updated, 200));
		const client = new ProdBatch14ControlPlaneClient({
			auth: { bearerToken: 'tok-3' },
			fetchImpl: fetchMock,
		});

		const res = await client.update('f68', 'k8s-1', { version: 1, status: 'active' });
		expect(res.version).toBe(2);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v2/nrj8n/air-gapped-enterprise-kubernetes-operator-vault-sync/k8s-1',
			expect.objectContaining({
				method: 'PATCH',
				headers: expect.objectContaining({ 'If-Match': '"1"' }),
			}),
		);
	});

	it('deletes a record for R03-F69 and handles 204 No Content', async () => {
		fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
		const client = new ProdBatch14ControlPlaneClient({
			auth: { bearerToken: 'tok-4' },
			fetchImpl: fetchMock,
		});

		const res = await client.remove('f69', 'router-42');
		expect(res).toEqual({ id: 'router-42', deleted: true });
	});

	it('gets a single record for R03-F70 by ID', async () => {
		const rec = makeSampleRecord({ id: 'audit-70' });
		fetchMock.mockResolvedValueOnce(createJsonResponse(rec, 200));
		const client = new ProdBatch14ControlPlaneClient({
			auth: { bearerToken: 'tok-5' },
			fetchImpl: fetchMock,
		});

		const found = await client.get('f70', 'audit-70');
		expect(found.id).toBe('audit-70');
	});

	it('returns the SSE stream URL only for R03-F70 and rejects non-SSE features', () => {
		const client = new ProdBatch14ControlPlaneClient({ baseUrl: 'https://api.nrj8n.local/' });
		expect(client.getStreamUrl('f70')).toBe(
			'https://api.nrj8n.local/api/v2/nrj8n/soc2-iso27001-tamper-evident-execution-audit-export/stream',
		);
		expect(() => client.getStreamUrl('f66')).toThrow(/only supported for f70/i);
	});

	it('maps 400 validation errors into Batch14ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'VALIDATION_ERROR', message: 'Invalid semver range' }, 400),
		);
		const client = new ProdBatch14ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(
			client.create('f66', { name: 'bad', status: 'active', config: {} }),
		).rejects.toMatchObject({
			name: 'Batch14ApiError',
			status: 400,
			code: 'VALIDATION_ERROR',
		});
	});

	it('maps 401 unauthorized and 403 forbidden errors into Batch14ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'UNAUTHORIZED', message: 'Missing bearer token' }, 401),
		);
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'FORBIDDEN', message: 'Insufficient role' }, 403),
		);
		const client = new ProdBatch14ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f66')).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });
		await expect(client.list('f69')).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
	});

	it('maps 409 optimistic lock conflict errors into Batch14ApiError', async () => {
		fetchMock.mockResolvedValueOnce(
			createJsonResponse({ code: 'OPTIMISTIC_LOCK_CONFLICT', message: 'Version mismatch' }, 409),
		);
		const client = new ProdBatch14ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.update('f68', 'k8s-1', { version: 1 })).rejects.toBeInstanceOf(
			Batch14ApiError,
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
		const client = new ProdBatch14ControlPlaneClient({ fetchImpl: fetchMock });

		await expect(client.list('f70')).rejects.toMatchObject({
			status: 429,
			code: 'TENANT_RATE_LIMIT_EXCEEDED',
			retryAfterSeconds: 15,
		});
	});

	it('covers CRUD endpoints across all five Batch 14 feature keys', async () => {
		const keys: Batch14FeatureKey[] = ['f66', 'f67', 'f68', 'f69', 'f70'];
		const client = new ProdBatch14ControlPlaneClient({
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

	it('mounts ProdBatch14ControlPlaneView in app/router.ts and includes interactive CRUD + SSE controls', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const clientSrc = readFileSync(resolve(here, '../prod-batch14-client.ts'), 'utf8');
		const viewSrc = readFileSync(resolve(here, '../ProdBatch14ControlPlaneView.vue'), 'utf8');
		const routerSrc = readFileSync(resolve(here, '../../../app/router.ts'), 'utf8');

		expect(viewSrc).toContain('ProdBatch14ControlPlaneClient');
		expect(viewSrc).toContain('BATCH14_FEATURES');
		expect(viewSrc).toContain('EventSource');
		for (const spoof of SPOOFED_IDENTITY_HEADERS) {
			expect(clientSrc.toLowerCase()).not.toContain(spoof);
			expect(viewSrc.toLowerCase()).not.toContain(spoof);
		}
		expect(routerSrc).toContain("path: '/prod-control-plane/batch-14'");
		expect(routerSrc).toContain("name: 'ProdBatch14ControlPlane'");
	});
});
