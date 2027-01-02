export type PdfProfile = 'PDF/A-2b' | 'PDF/A-3b' | 'PDF-1.7';
export interface PdfExportInput {
	reportTitle: string;
	templateId: string;
	pdfProfile: PdfProfile;
	brandColorHex: string;
	htmlBody: string;
	renderer: 'chromium' | 'libreoffice';
	slaBudgetMs: number;
}
export interface PdfExportRecord {
	id: string;
	status: 'queued' | 'rendered' | 'archived' | 'failed';
	version: number;
	reportTitle: string;
	templateId: string;
	pdfProfile: PdfProfile;
	artifactRef: string | null;
	artifactMimeType: 'text/html' | 'application/pdf';
	artifactChecksumSha256: string;
	artifactProofDigestSha256: string | null;
	renderMode: 'deterministic-html-fallback' | 'r01-renderer';
	byteLength: number;
	renderLatencyMs: number | null;
	degradedFallbackUsed: boolean;
	createdAt: string;
	updatedAt: string;
}
const uuid = (v: unknown): v is string =>
	typeof v === 'string' &&
	/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const object = (v: unknown): v is Record<string, unknown> =>
	typeof v === 'object' && v !== null && !Array.isArray(v);
const integer = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const text = (v: unknown, max: number): v is string =>
	typeof v === 'string' && v.length > 0 && v.length <= max;
const profile = (v: unknown): v is PdfProfile =>
	v === 'PDF/A-2b' || v === 'PDF/A-3b' || v === 'PDF-1.7';
const status = (v: unknown): v is PdfExportRecord['status'] =>
	v === 'queued' || v === 'rendered' || v === 'archived' || v === 'failed';
function invalid(): never {
	throw new Error('Invalid PDF export response.');
}
export function parsePdfExport(v: unknown, expectedId?: string): PdfExportRecord {
	if (
		!object(v) ||
		Object.keys(v).some(
			(k) =>
				![
					'schemaVersion',
					'id',
					'status',
					'version',
					'reportTitle',
					'templateId',
					'pdfProfile',
					'artifactRef',
					'artifactMimeType',
					'artifactChecksumSha256',
					'artifactProofDigestSha256',
					'renderMode',
					'byteLength',
					'renderLatencyMs',
					'degradedFallbackUsed',
					'createdAt',
					'updatedAt',
					'htmlFallback',
				].includes(k),
		) ||
		!uuid(v.id) ||
		(expectedId !== undefined && v.id !== expectedId) ||
		!status(v.status) ||
		!integer(v.version, 1, 2147483647) ||
		!text(v.reportTitle, 160) ||
		!text(v.templateId, 128) ||
		!profile(v.pdfProfile) ||
		!digest(v.artifactChecksumSha256) ||
		!integer(v.byteLength, 1, 64 * 1024 * 1024) ||
		typeof v.degradedFallbackUsed !== 'boolean' ||
		typeof v.createdAt !== 'string' ||
		typeof v.updatedAt !== 'string' ||
		(v.renderLatencyMs !== null && !integer(v.renderLatencyMs, 0, Number.MAX_SAFE_INTEGER))
	)
		return invalid();
	const fallback =
		v.artifactMimeType === 'text/html' &&
		v.renderMode === 'deterministic-html-fallback' &&
		v.artifactRef === null &&
		v.artifactProofDigestSha256 === null &&
		v.degradedFallbackUsed === true &&
		v.renderLatencyMs === null &&
		v.status !== 'rendered';
	const rendered =
		v.artifactMimeType === 'application/pdf' &&
		v.renderMode === 'r01-renderer' &&
		v.artifactRef === 'nrj8n-pdf:' + v.id &&
		digest(v.artifactProofDigestSha256) &&
		v.degradedFallbackUsed === false &&
		v.renderLatencyMs !== null &&
		v.status === 'rendered';
	if (!fallback && !rendered) return invalid();
	return {
		id: v.id,
		status: v.status,
		version: v.version,
		reportTitle: v.reportTitle,
		templateId: v.templateId,
		pdfProfile: v.pdfProfile,
		artifactRef: rendered ? 'nrj8n-pdf:' + v.id : null,
		artifactMimeType: rendered ? 'application/pdf' : 'text/html',
		artifactChecksumSha256: v.artifactChecksumSha256,
		artifactProofDigestSha256: rendered ? String(v.artifactProofDigestSha256) : null,
		renderMode: rendered ? 'r01-renderer' : 'deterministic-html-fallback',
		byteLength: v.byteLength,
		renderLatencyMs: v.renderLatencyMs,
		degradedFallbackUsed: v.degradedFallbackUsed,
		createdAt: v.createdAt,
		updatedAt: v.updatedAt,
	};
}
function endpoint(project: string, id?: string, action?: 'download' | 'progress') {
	if (
		!/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(project) ||
		(id !== undefined && !uuid(id)) ||
		(action !== undefined && id === undefined)
	)
		throw new Error('Invalid workspace or export.');
	const url = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (url.origin !== window.location.origin) throw new Error('Invalid editor base path.');
	url.pathname =
		url.pathname.replace(/\/?$/, '/') +
		'api/v2/nrj8n/r01-deterministic-pdf-branded-report-export/' +
		encodeURIComponent(project) +
		(id !== undefined ? '/' + id : '') +
		(action !== undefined ? '/' + action : '');
	url.search = '';
	url.hash = '';
	return url;
}
async function request(url: URL, body?: PdfExportInput, key?: string) {
	if (body !== undefined && !uuid(key)) throw new Error('Invalid idempotency key.');
	const response = await fetch(url, {
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
		...(body !== undefined
			? {
					method: 'POST',
					headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key ?? '' },
					body: JSON.stringify({ schemaVersion: 1, export: body }),
				}
			: {}),
	});
	if (!response.ok) throw new Error('PDF export request failed (' + response.status + ').');
	const value: unknown = await response.json();
	if (!object(value) || !object(value.data) || value.data.schemaVersion !== 1) return invalid();
	return value.data;
}
export async function listPdfExports(project: string) {
	const v = await request(endpoint(project));
	if (!Array.isArray(v.entries) || v.entries.length > 50) return invalid();
	const records = v.entries.map((r: unknown) => parsePdfExport(r));
	if (new Set(records.map((r) => r.id)).size !== records.length) return invalid();
	return records;
}
export async function readPdfExport(project: string, id: string) {
	return parsePdfExport(await request(endpoint(project, id)), id);
}
export async function createPdfExport(project: string, input: PdfExportInput, key: string) {
	if (
		!text(input.reportTitle.trim(), 160) ||
		input.reportTitle.trim().length < 2 ||
		!/^[A-Za-z0-9_.:-]{2,128}$/.test(input.templateId) ||
		!profile(input.pdfProfile) ||
		!/^#[a-f0-9]{6}$/i.test(input.brandColorHex) ||
		!text(input.htmlBody, 200000) ||
		(input.renderer !== 'chromium' && input.renderer !== 'libreoffice') ||
		!integer(input.slaBudgetMs, 50, 900)
	)
		throw new Error('Invalid report details.');
	const v = await request(endpoint(project), input, key);
	if (
		!uuid(v.jobId) ||
		!status(v.status) ||
		!integer(v.version, 1, 2147483647) ||
		typeof v.deduplicated !== 'boolean'
	)
		return invalid();
	return { jobId: v.jobId, status: v.status, version: v.version, deduplicated: v.deduplicated };
}
export function parsePdfProgress(value: unknown, id: string) {
	if (
		!object(value) ||
		Object.keys(value).some(
			(k) =>
				![
					'schemaVersion',
					'id',
					'status',
					'version',
					'artifactChecksumSha256',
					'artifactMimeType',
					'degradedFallbackUsed',
				].includes(k),
		) ||
		value.schemaVersion !== 1 ||
		value.id !== id ||
		!uuid(value.id) ||
		!status(value.status) ||
		!integer(value.version, 1, 2147483647) ||
		!digest(value.artifactChecksumSha256) ||
		(value.artifactMimeType !== 'text/html' && value.artifactMimeType !== 'application/pdf') ||
		typeof value.degradedFallbackUsed !== 'boolean'
	)
		return invalid();
	return { id: value.id, status: value.status, version: value.version };
}
export const pdfProgress = (project: string, id: string) => endpoint(project, id, 'progress').href;
export async function downloadPdfExport(project: string, record: PdfExportRecord) {
	if (record.status !== 'queued' && record.status !== 'rendered')
		throw new Error('No downloadable artifact.');
	const response = await fetch(endpoint(project, record.id, 'download'), {
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
	});
	if (!response.ok) throw new Error('Download failed (' + response.status + ').');
	if (response.headers.get('Content-Type')?.split(';')[0] !== record.artifactMimeType)
		throw new Error('Artifact changed; refresh report.');
	const bytes = await response.arrayBuffer();
	if (bytes.byteLength !== record.byteLength)
		throw new Error('Artifact length mismatch; refresh report.');
	const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (x) =>
		x.toString(16).padStart(2, '0'),
	).join('');
	if (hash !== record.artifactChecksumSha256)
		throw new Error('Artifact checksum mismatch; refresh report.');
	return {
		blob: new Blob([bytes], { type: record.artifactMimeType }),
		filename:
			'report-' + record.id + (record.artifactMimeType === 'application/pdf' ? '.pdf' : '.html'),
	};
}
