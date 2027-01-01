export type Batch2FeatureSlug = 'r03-f06' | 'r03-f07' | 'r03-f08' | 'r03-f09' | 'r03-f10';

export interface Batch2FeatureMeta {
	slug: Batch2FeatureSlug;
	code: string;
	title: string;
	description: string;
	endpoint: string;
}

export const BATCH2_ENDPOINTS: Readonly<Record<Batch2FeatureSlug, string>> = {
	'r03-f06': '/api/v2/nrj8n/queue-mode-worker-autoscaling',
	'r03-f07': '/api/v2/nrj8n/credential-vault-oauth-broker',
	'r03-f08': '/api/v2/nrj8n/replay-dead-letter-debugger',
	'r03-f09': '/api/v2/nrj8n/r22-authzed-rebac-tenant-isolation',
	'r03-f10': '/api/v2/nrj8n/r38-unified-ai-router-dlp-guardrails',
};

export const BATCH2_FEATURES: readonly Batch2FeatureMeta[] = [
	{
		slug: 'r03-f06',
		code: 'R03-F06',
		title: 'Queue Mode & Worker Autoscaling',
		description: 'Manage queue worker pools, scaling thresholds, and backpressure policies.',
		endpoint: BATCH2_ENDPOINTS['r03-f06'],
	},
	{
		slug: 'r03-f07',
		code: 'R03-F07',
		title: 'Credential Vault & OAuth Broker',
		description: 'Configure KMS-backed credential vaults, token rotation, and OAuth brokers.',
		endpoint: BATCH2_ENDPOINTS['r03-f07'],
	},
	{
		slug: 'r03-f08',
		code: 'R03-F08',
		title: 'Replay & Dead-Letter Debugger',
		description: 'Inspect dead-letter queues, replay rules, and deterministic execution snapshots.',
		endpoint: BATCH2_ENDPOINTS['r03-f08'],
	},
	{
		slug: 'r03-f09',
		code: 'R03-F09',
		title: 'AuthZed ReBAC & Tenant Isolation',
		description:
			'Enforce relationship-based access schemas and strict tenant isolation boundaries.',
		endpoint: BATCH2_ENDPOINTS['r03-f09'],
	},
	{
		slug: 'r03-f10',
		code: 'R03-F10',
		title: 'Unified AI Router & DLP Guardrails',
		description: 'Control LLM routing policies, fallback providers, and DLP redaction guardrails.',
		endpoint: BATCH2_ENDPOINTS['r03-f10'],
	},
];

export const FORBIDDEN_SPOOFABLE_HEADERS = [
	'x-tenant-id',
	'x-actor-id',
	'x-actor-roles',
	'x-actor-permissions',
] as const;

export interface ProdBatch2AuthConfig {
	bearerToken?: string;
	apiKey?: string;
}

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface ProdBatch2ClientOptions {
	baseUrl?: string;
	auth?: ProdBatch2AuthConfig;
	fetchFn?: FetchLike;
}

export interface ControlPlaneRecord {
	id: string;
	name: string;
	status: string;
	version: number;
	config: Record<string, unknown>;
	createdAt?: string;
	updatedAt?: string;
}

export interface ListRecordsParams {
	limit?: number;
	offset?: number;
	status?: string;
}

export interface CreateRecordInput {
	name: string;
	status?: string;
	config?: Record<string, unknown>;
	idempotencyKey?: string;
}

export interface UpdateRecordInput {
	name?: string;
	status?: string;
	config?: Record<string, unknown>;
	expectedVersion: number;
}

export interface DeleteRecordResult {
	id: string;
	deleted: boolean;
}

export interface SseStreamParams {
	since?: string;
	recordId?: string;
}

export interface NormalizedApiResult<T> {
	ok: boolean;
	status: number;
	data?: T;
	errorCode?: string;
	errorMessage?: string;
	degradedFallbackUsed?: boolean;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readStringField(obj: Record<string, unknown>, key: string): string | undefined {
	const value = obj[key];
	return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function defaultErrorCodeForStatus(status: number): string {
	switch (status) {
		case 400:
			return 'BAD_REQUEST';
		case 401:
			return 'UNAUTHORIZED';
		case 403:
			return 'FORBIDDEN';
		case 404:
			return 'NOT_FOUND';
		case 409:
			return 'VERSION_CONFLICT';
		case 429:
			return 'RATE_LIMITED';
		default:
			return status >= 500 ? 'INTERNAL_ERROR' : 'REQUEST_FAILED';
	}
}

function detectDegradedFallback(response: Response, body: unknown): boolean {
	const headerValue = response.headers.get('x-degraded-fallback');
	if (headerValue === 'true' || headerValue === '1') {
		return true;
	}
	if (isPlainRecord(body)) {
		if (body.degradedFallbackUsed === true || body.degraded === true) {
			return true;
		}
		if (isPlainRecord(body.meta) && body.meta.degradedFallbackUsed === true) {
			return true;
		}
	}
	return false;
}

function extractErrorDetails(
	status: number,
	statusText: string,
	body: unknown,
): { errorCode: string; errorMessage: string } {
	let errorCode: string | undefined;
	let errorMessage: string | undefined;

	if (isPlainRecord(body)) {
		errorCode = readStringField(body, 'errorCode') ?? readStringField(body, 'code');
		errorMessage = readStringField(body, 'errorMessage') ?? readStringField(body, 'message');

		if (isPlainRecord(body.error)) {
			errorCode = errorCode ?? readStringField(body.error, 'code');
			errorMessage = errorMessage ?? readStringField(body.error, 'message');
		} else if (typeof body.error === 'string' && body.error.length > 0) {
			errorMessage = errorMessage ?? body.error;
		}
	}

	return {
		errorCode: errorCode ?? defaultErrorCodeForStatus(status),
		errorMessage: errorMessage ?? (statusText.length > 0 ? statusText : `HTTP ${status}`),
	};
}

function generateIdempotencyKey(): string {
	if (
		typeof globalThis.crypto !== 'undefined' &&
		typeof globalThis.crypto.randomUUID === 'function'
	) {
		return globalThis.crypto.randomUUID();
	}
	return `idem-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

async function parseResponseBody(response: Response): Promise<unknown> {
	if (response.status === 204) {
		return undefined;
	}
	const text = await response.text();
	if (text.trim().length === 0) {
		return undefined;
	}
	try {
		return JSON.parse(text) as unknown;
	} catch {
		return { message: text };
	}
}

function normalizeRecordList(body: unknown): ControlPlaneRecord[] {
	if (Array.isArray(body)) {
		return body as ControlPlaneRecord[];
	}
	if (isPlainRecord(body)) {
		if (Array.isArray(body.items)) {
			return body.items as ControlPlaneRecord[];
		}
		if (Array.isArray(body.records)) {
			return body.records as ControlPlaneRecord[];
		}
		if (Array.isArray(body.data)) {
			return body.data as ControlPlaneRecord[];
		}
	}
	return [];
}

function normalizeSingleRecord(body: unknown): ControlPlaneRecord | undefined {
	if (!isPlainRecord(body)) {
		return undefined;
	}
	if (isPlainRecord(body.data) && typeof body.data.id === 'string') {
		return body.data as unknown as ControlPlaneRecord;
	}
	if (isPlainRecord(body.record) && typeof body.record.id === 'string') {
		return body.record as unknown as ControlPlaneRecord;
	}
	if (typeof body.id === 'string') {
		return body as unknown as ControlPlaneRecord;
	}
	return undefined;
}

export class ProdBatch2Client {
	private readonly baseUrl: string;
	private readonly fetchFn: FetchLike;
	private auth: ProdBatch2AuthConfig;

	constructor(options: ProdBatch2ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = { ...(options.auth ?? {}) };
		this.fetchFn = options.fetchFn ?? (async (input, init) => await globalThis.fetch(input, init));
	}

	setAuth(auth: ProdBatch2AuthConfig): void {
		this.auth = { ...auth };
	}

	getEndpoint(slug: Batch2FeatureSlug): string {
		return `${this.baseUrl}${BATCH2_ENDPOINTS[slug]}`;
	}

	getSseStreamUrl(slug: Batch2FeatureSlug, params?: SseStreamParams): string {
		const url = `${this.getEndpoint(slug)}/events`;
		if (!params) {
			return url;
		}
		const searchParams = new URLSearchParams();
		if (params.since) {
			searchParams.set('since', params.since);
		}
		if (params.recordId) {
			searchParams.set('recordId', params.recordId);
		}
		const query = searchParams.toString();
		return query.length > 0 ? `${url}?${query}` : url;
	}

	private buildHeaders(extra?: {
		contentType?: boolean;
		idempotencyKey?: string;
		ifMatch?: string;
	}): Record<string, string> {
		const headers: Record<string, string> = {
			Accept: 'application/json',
		};

		if (extra?.contentType) {
			headers['Content-Type'] = 'application/json';
		}

		const bearerToken = this.auth.bearerToken?.trim();
		const apiKey = this.auth.apiKey?.trim();

		if (bearerToken && bearerToken.length > 0) {
			headers.Authorization = `Bearer ${bearerToken}`;
		} else if (apiKey && apiKey.length > 0) {
			headers['X-N8N-API-KEY'] = apiKey;
		}

		if (extra?.idempotencyKey) {
			headers['Idempotency-Key'] = extra.idempotencyKey;
		}

		if (extra?.ifMatch) {
			headers['If-Match'] = extra.ifMatch;
		}

		return headers;
	}

	private async executeRequest<T>(
		url: string,
		init: RequestInit,
		mapSuccess: (body: unknown) => T | undefined,
	): Promise<NormalizedApiResult<T>> {
		try {
			const response = await this.fetchFn(url, init);
			const body = await parseResponseBody(response);
			const degradedFallbackUsed = detectDegradedFallback(response, body);

			if (!response.ok) {
				const { errorCode, errorMessage } = extractErrorDetails(
					response.status,
					response.statusText,
					body,
				);
				return {
					ok: false,
					status: response.status,
					errorCode,
					errorMessage,
					degradedFallbackUsed,
				};
			}

			return {
				ok: true,
				status: response.status,
				data: mapSuccess(body),
				degradedFallbackUsed,
			};
		} catch (error: unknown) {
			const errorMessage = error instanceof Error ? error.message : 'Network request failed';
			return {
				ok: false,
				status: 0,
				errorCode: 'NETWORK_ERROR',
				errorMessage,
				degradedFallbackUsed: false,
			};
		}
	}

	async listRecords(
		slug: Batch2FeatureSlug,
		params?: ListRecordsParams,
	): Promise<NormalizedApiResult<ControlPlaneRecord[]>> {
		const searchParams = new URLSearchParams();
		if (typeof params?.limit === 'number') {
			searchParams.set('limit', String(params.limit));
		}
		if (typeof params?.offset === 'number') {
			searchParams.set('offset', String(params.offset));
		}
		if (params?.status) {
			searchParams.set('status', params.status);
		}
		const query = searchParams.toString();
		const url = query.length > 0 ? `${this.getEndpoint(slug)}?${query}` : this.getEndpoint(slug);

		return await this.executeRequest<ControlPlaneRecord[]>(
			url,
			{
				method: 'GET',
				headers: this.buildHeaders(),
			},
			(body) => normalizeRecordList(body),
		);
	}

	async createRecord(
		slug: Batch2FeatureSlug,
		input: CreateRecordInput,
		idempotencyKey?: string,
	): Promise<NormalizedApiResult<ControlPlaneRecord>> {
		const resolvedKey =
			(idempotencyKey ?? input.idempotencyKey ?? '').trim() || generateIdempotencyKey();
		const payload = {
			name: input.name,
			status: input.status ?? 'active',
			config: input.config ?? {},
		};

		return await this.executeRequest<ControlPlaneRecord>(
			this.getEndpoint(slug),
			{
				method: 'POST',
				headers: this.buildHeaders({
					contentType: true,
					idempotencyKey: resolvedKey,
				}),
				body: JSON.stringify(payload),
			},
			(body) => normalizeSingleRecord(body),
		);
	}

	async updateRecord(
		slug: Batch2FeatureSlug,
		id: string,
		input: UpdateRecordInput,
	): Promise<NormalizedApiResult<ControlPlaneRecord>> {
		const url = `${this.getEndpoint(slug)}/${encodeURIComponent(id)}`;
		const payload: Record<string, unknown> = {
			expectedVersion: input.expectedVersion,
		};
		if (input.name !== undefined) {
			payload.name = input.name;
		}
		if (input.status !== undefined) {
			payload.status = input.status;
		}
		if (input.config !== undefined) {
			payload.config = input.config;
		}

		return await this.executeRequest<ControlPlaneRecord>(
			url,
			{
				method: 'PATCH',
				headers: this.buildHeaders({
					contentType: true,
					ifMatch: `"${input.expectedVersion}"`,
				}),
				body: JSON.stringify(payload),
			},
			(body) => normalizeSingleRecord(body),
		);
	}

	async deleteRecord(
		slug: Batch2FeatureSlug,
		id: string,
	): Promise<NormalizedApiResult<DeleteRecordResult>> {
		const url = `${this.getEndpoint(slug)}/${encodeURIComponent(id)}`;

		return await this.executeRequest<DeleteRecordResult>(
			url,
			{
				method: 'DELETE',
				headers: this.buildHeaders(),
			},
			(body) => {
				if (isPlainRecord(body) && typeof body.deleted === 'boolean') {
					return {
						id: readStringField(body, 'id') ?? id,
						deleted: body.deleted,
					};
				}
				return { id, deleted: true };
			},
		);
	}
}
