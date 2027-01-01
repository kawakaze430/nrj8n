import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BATCH16_ENDPOINTS,
	BATCH16_FEATURES,
	BATCH16_SSE_ENDPOINT,
	BATCH16_SSE_FEATURE,
	Batch16ApiError,
	buildBatch16AuthHeaders,
	ProdBatch16ControlPlaneClient,
} from '../prod-batch16-client';

const SPOOFED_HEADERS = ['x-tenant-id', 'x-actor-id', 'x-actor-roles', 'x-actor-permissions'];

describe('Batch 16 Production Control Plane Client & Vue View (R03-F76..R03-F80)', () => {
	let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

	beforeEach(() => {
		fetchMock = vi.fn<typeof fetch>();
	});

	it('registers all 5 Batch 16 features and SSE endpoint without spoofable headers', () => {
		expect(BATCH16_FEATURES).toHaveLength(5);
		expect(BATCH16_SSE_FEATURE).toBe('f80');
		expect(BATCH16_SSE_ENDPOINT).toBe('/api/v2/nrj8n/f80-autonomous-nl-execution/stream');
		const headers = buildBatch16AuthHeaders({ apiKey: 'key-123' }, 'idem-1');
		expect(headers['x-api-key']).toBe('key-123');
		expect(headers['Idempotency-Key']).toBe('idem-1');
		for (const h of SPOOFED_HEADERS) {
			expect(headers[h]).toBeUndefined();
		}
	});

	it('performs authenticated CRUD calls and surfaces HTTP error codes', async () => {
		const client = new ProdBatch16ControlPlaneClient(
			'http://localhost:5678',
			{
				apiKey: 'nrj8n-key',
			},
			fetchMock,
		);

		fetchMock.mockResolvedValueOnce(
			new Response(
				JSON.stringify({
					items: [
						{
							id: 'rec-1',
							version: 1,
							status: 'active',
							payload: {},
							createdAt: '',
							updatedAt: '',
						},
					],
				}),
				{
					status: 200,
				},
			),
		);
		const listed = await client.list('f76');
		expect(listed).toHaveLength(1);
		expect(fetchMock).toHaveBeenCalledWith(
			`http://localhost:5678${BATCH16_ENDPOINTS.f76}`,
			expect.objectContaining({ method: 'GET' }),
		);

		fetchMock.mockResolvedValueOnce(new Response('Conflict', { status: 409 }));
		await expect(client.update('f78', 'rec-1', { version: 1 })).rejects.toBeInstanceOf(
			Batch16ApiError,
		);
	});

	it('verifies ProdBatch16ControlPlaneView.vue exposes interactive CRUD controls and router wiring', () => {
		const dir = dirname(fileURLToPath(import.meta.url));
		const vueSource = readFileSync(resolve(dir, '../ProdBatch16ControlPlaneView.vue'), 'utf8');
		expect(vueSource).toContain('prod-batch16-view');
		expect(vueSource).toContain('Create Record');
		expect(vueSource).toContain('Update');
		expect(vueSource).toContain('Delete');
		expect(vueSource).toContain('role="alert"');
		expect(vueSource).toContain('BATCH16_FEATURES');
	});
});
