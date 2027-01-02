export type SearchMode = 'hybrid' | 'lexical_only' | 'vector_only';
export type IndexStatus = 'pending' | 'degraded_lexical' | 'indexed';
export interface IndexRecord {
	id: string;
	indexName: string;
	documentId: string;
	revision: string;
	status: IndexStatus;
	version: number;
	receiptId: string | null;
	degradedFallbackUsed: boolean;
}
export interface SearchHit {
	documentId: string;
	revision: string;
	score: number;
	lexicalRank: number | null;
	vectorRank: number | null;
	contentRef: string;
}
export interface SearchResult {
	mode: SearchMode;
	degradedFallbackUsed: boolean;
	elapsedMs: number;
	results: SearchHit[];
}
export interface SearchInput {
	indexName: string;
	query: string;
	limit: number;
	lexicalWeight: number;
	vectorWeight: number;
}
export interface DocumentReference {
	indexName: string;
	documentId: string;
	revision: string;
}
const object = (v: unknown): v is Record<string, unknown> =>
	!!v && typeof v === 'object' && !Array.isArray(v);
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const hash = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const int = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const status = (v: unknown): v is IndexStatus =>
	v === 'pending' || v === 'degraded_lexical' || v === 'indexed';
const rank = (v: unknown): v is number | null => v === null || int(v, 1, 200);
const mode = (v: unknown): v is SearchMode =>
	v === 'hybrid' || v === 'lexical_only' || v === 'vector_only';
const invalid = (): never => {
	throw new Error('Invalid signed search result.');
};
export function parseIndex(v: unknown, expectedIndex?: string): IndexRecord {
	if (
		!object(v) ||
		Object.keys(v).some(
			(k) =>
				![
					'schemaVersion',
					'id',
					'indexName',
					'documentId',
					'revision',
					'status',
					'version',
					'receiptId',
					'degradedFallbackUsed',
				].includes(k),
		) ||
		!hash(v.id) ||
		!ref(v.indexName) ||
		(expectedIndex !== undefined && v.indexName !== expectedIndex) ||
		!ref(v.documentId) ||
		!ref(v.revision) ||
		!status(v.status) ||
		!int(v.version, 1, 2147483647) ||
		typeof v.degradedFallbackUsed !== 'boolean' ||
		(v.status === 'pending' ? v.receiptId !== null : !ref(v.receiptId)) ||
		v.degradedFallbackUsed !== (v.status === 'degraded_lexical')
	)
		return invalid();
	return {
		id: v.id,
		indexName: v.indexName,
		documentId: v.documentId,
		revision: v.revision,
		status: v.status,
		version: v.version,
		receiptId: v.receiptId as string | null,
		degradedFallbackUsed: v.degradedFallbackUsed,
	};
}
export function parseSearch(v: unknown, max = 50): SearchResult {
	if (
		!object(v) ||
		Object.keys(v).some(
			(k) => !['schemaVersion', 'mode', 'degradedFallbackUsed', 'results', 'elapsedMs'].includes(k),
		) ||
		!mode(v.mode) ||
		typeof v.degradedFallbackUsed !== 'boolean' ||
		v.degradedFallbackUsed !== (v.mode !== 'hybrid') ||
		!int(v.elapsedMs, 0, Number.MAX_SAFE_INTEGER) ||
		!Array.isArray(v.results) ||
		v.results.length > max
	)
		return invalid();
	const m = v.mode,
		seen = new Set<string>();
	const results = v.results.map((x: unknown) => {
		if (
			!object(x) ||
			Object.keys(x).some(
				(k) =>
					!['documentId', 'revision', 'score', 'lexicalRank', 'vectorRank', 'contentRef'].includes(
						k,
					),
			) ||
			!ref(x.documentId) ||
			!ref(x.revision) ||
			!ref(x.contentRef) ||
			typeof x.score !== 'number' ||
			!Number.isFinite(x.score) ||
			x.score <= 0 ||
			x.score > 1 ||
			!rank(x.lexicalRank) ||
			!rank(x.vectorRank) ||
			(x.lexicalRank === null && x.vectorRank === null) ||
			(m === 'lexical_only' && x.vectorRank !== null) ||
			(m === 'vector_only' && x.lexicalRank !== null) ||
			seen.has(x.documentId)
		)
			return invalid();
		seen.add(x.documentId);
		return {
			documentId: x.documentId,
			revision: x.revision,
			contentRef: x.contentRef,
			score: x.score,
			lexicalRank: x.lexicalRank,
			vectorRank: x.vectorRank,
		};
	});
	return { mode: m, degradedFallbackUsed: v.degradedFallbackUsed, elapsedMs: v.elapsedMs, results };
}
function endpoint(project: string, path: string) {
	if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(project)) throw new Error('Invalid workspace.');
	const url = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (url.origin !== window.location.origin) throw new Error('Invalid editor base path.');
	url.pathname =
		url.pathname.replace(/\/?$/, '/') +
		'api/v2/nrj8n/r24-hybrid-lexical-vector-search-adapter/' +
		encodeURIComponent(project) +
		path;
	url.hash = '';
	url.search = '';
	return url;
}
async function request(url: URL, signal?: AbortSignal, body?: unknown, key?: string) {
	const headers: Record<string, string> = {};
	if (body !== undefined) headers['Content-Type'] = 'application/json';
	if (key !== undefined) {
		if (!/^[a-f0-9-]{36}$/i.test(key)) throw new Error('Invalid request key.');
		headers['Idempotency-Key'] = key;
	}
	const response = await fetch(url, {
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
		signal,
		headers,
		...(body !== undefined ? { method: 'POST', body: JSON.stringify(body) } : {}),
	});
	if (!response.ok) throw new Error('Search request failed (' + response.status + ').');
	const value: unknown = await response.json();
	if (!object(value) || !object(value.data) || value.data.schemaVersion !== 1) return invalid();
	return value.data;
}
export async function queryHybrid(project: string, input: SearchInput, signal?: AbortSignal) {
	if (
		!ref(input.indexName) ||
		!input.query.trim() ||
		input.query.length > 2048 ||
		!int(input.limit, 1, 50) ||
		![input.lexicalWeight, input.vectorWeight].every(
			(v) => Number.isFinite(v) && v >= 0 && v <= 1,
		) ||
		input.lexicalWeight + input.vectorWeight <= 0
	)
		throw new Error('Enter an index, query and valid weights.');
	return parseSearch(
		await request(endpoint(project, '/query'), signal, { schemaVersion: 1, search: input }),
		input.limit,
	);
}
export async function listIndex(project: string, index: string, offset = 0, signal?: AbortSignal) {
	if (!ref(index) || !int(offset, 0, 1000000)) throw new Error('Invalid index page.');
	const url = endpoint(project, '/index');
	url.searchParams.set('indexName', index);
	url.searchParams.set('limit', '25');
	url.searchParams.set('offset', String(offset));
	const result = await request(url, signal);
	if (!Array.isArray(result.items) || result.items.length > 25) return invalid();
	const records = result.items.map((x: unknown) => parseIndex(x, index));
	if (new Set(records.map((r) => r.id)).size !== records.length) return invalid();
	return records;
}
export async function registerIndex(
	project: string,
	document: DocumentReference,
	key: string,
	signal?: AbortSignal,
) {
	if (!ref(document.indexName) || !ref(document.documentId) || !ref(document.revision))
		throw new Error('Enter a committed document reference and revision.');
	return parseIndex(
		await request(endpoint(project, '/index'), signal, { schemaVersion: 1, document }, key),
		document.indexName,
	);
}
export const indexProgress = (project: string, id: string) => {
	if (!hash(id)) return invalid();
	return endpoint(project, '/index/' + id + '/progress').href;
};
