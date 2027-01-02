import {
	createPdfExport,
	downloadPdfExport,
	listPdfExports,
	parsePdfExport,
	parsePdfProgress,
	readPdfExport,
} from './nrj8n-pdf-export.api';
import { createHash, webcrypto } from 'node:crypto';
import { vi } from 'vitest';

const id = '00000000-0000-4000-8000-000000000001',
	bytes = new TextEncoder().encode('<h1>Report</h1>'),
	hash = createHash('sha256').update(bytes).digest('hex');
const row = {
	id,
	status: 'queued',
	version: 1,
	reportTitle: 'Report',
	templateId: 'report.v1',
	pdfProfile: 'PDF/A-2b',
	artifactRef: null,
	artifactMimeType: 'text/html',
	artifactChecksumSha256: hash,
	artifactProofDigestSha256: null,
	renderMode: 'deterministic-html-fallback',
	byteLength: bytes.length,
	renderLatencyMs: null,
	degradedFallbackUsed: true,
	createdAt: '2027-01-01T00:00:00.000Z',
	updatedAt: '2027-01-01T00:00:00.000Z',
};
const input = {
	reportTitle: 'Report',
	templateId: 'report.v1',
	pdfProfile: 'PDF/A-2b' as const,
	brandColorHex: '#112233',
	htmlBody: '<h1>Report</h1>',
	renderer: 'chromium' as const,
	slaBudgetMs: 900,
};
afterEach(() => vi.unstubAllGlobals());

describe('F24 same-origin native PDF export API', () => {
	it('strictly distinguishes a fallback from verified PDF and refuses forged metadata', () => {
		expect(parsePdfExport(row)).toMatchObject({ status: 'queued', artifactMimeType: 'text/html' });
		expect(() =>
			parsePdfExport({ ...row, artifactMimeType: 'application/pdf', status: 'rendered' }),
		).toThrow();
		expect(() => parsePdfExport({ ...row, privateKey: 'do not expose' })).toThrow();
		expect(() => parsePdfExport(row, 'wrong')).toThrow();
		expect(
			parsePdfProgress(
				{
					schemaVersion: 1,
					id,
					status: 'queued',
					version: 1,
					artifactMimeType: 'text/html',
					artifactChecksumSha256: hash,
					degradedFallbackUsed: true,
				},
				id,
			),
		).toMatchObject({ id, version: 1 });
		expect(() => parsePdfProgress({ schemaVersion: 1, id: 'foreign' }, id)).toThrow();
	});
	it('uses a versioned, idempotent same-origin request and validates actual response data', async () => {
		const fetcher = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						data: {
							schemaVersion: 1,
							jobId: id,
							status: 'queued',
							version: 1,
							deduplicated: false,
						},
					}),
					{ status: 201 },
				),
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ data: { schemaVersion: 1, entries: [row], limit: 50 } })),
			)
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({ data: { schemaVersion: 1, ...row, htmlFallback: '<h1>Report</h1>' } }),
				),
			);
		vi.stubGlobal('fetch', fetcher);
		expect((await createPdfExport('project1', input, id)).jobId).toBe(id);
		const [url, options] = fetcher.mock.calls[0] as [URL, RequestInit];
		expect(url.href).toContain(
			'/api/v2/nrj8n/r01-deterministic-pdf-branded-report-export/project1',
		);
		expect(url.origin).toBe(window.location.origin);
		expect(options).toMatchObject({
			credentials: 'same-origin',
			redirect: 'error',
			method: 'POST',
			headers: { 'Idempotency-Key': id },
		});
		expect(JSON.parse(String(options.body))).toEqual({ schemaVersion: 1, export: input });
		expect(await listPdfExports('project1')).toHaveLength(1);
		expect(await readPdfExport('project1', id)).toEqual(parsePdfExport(row));
		await expect(listPdfExports('../foreign')).rejects.toThrow();
		expect(fetcher).toHaveBeenCalledTimes(3);
	});
	it('checks real artifact bytes and rejects a changed checksum or media type', async () => {
		vi.stubGlobal('crypto', webcrypto);
		const fetcher = vi
			.fn()
			.mockResolvedValueOnce(new Response(bytes, { headers: { 'Content-Type': 'text/html' } }))
			.mockResolvedValueOnce(
				new Response(new TextEncoder().encode('<h1>Change</h1>'), {
					headers: { 'Content-Type': 'text/html' },
				}),
			)
			.mockResolvedValueOnce(
				new Response(bytes, { headers: { 'Content-Type': 'application/pdf' } }),
			);
		vi.stubGlobal('fetch', fetcher);
		const record = parsePdfExport(row);
		expect((await downloadPdfExport('project1', record)).filename).toBe('report-' + id + '.html');
		await expect(downloadPdfExport('project1', record)).rejects.toThrow('checksum mismatch');
		await expect(downloadPdfExport('project1', record)).rejects.toThrow('Artifact changed');
	});
});
