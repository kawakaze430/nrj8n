export type Batch12FeatureKey = 'f56' | 'f57' | 'f58' | 'f59' | 'f60';

export type Batch12RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export type Batch12SseStatus = 'disconnected' | 'connecting' | 'connected' | 'error';

export interface Batch12FeatureDefinition {
	readonly key: Batch12FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly supportsSse: boolean;
	readonly description: string;
}

export const BATCH12_ENDPOINTS: Readonly<Record<Batch12FeatureKey, string>> = {
	f56: '/api/v2/nrj8n/pii-secret-dlp-redaction-tokenization-pipe',
	f57: '/api/v2/nrj8n/real-time-dead-letter-queue-bulk-error-triage',
	f58: '/api/v2/nrj8n/distributed-rate-limit-concurrency-governor',
	f59: '/api/v2/nrj8n/natural-language-to-verified-dag-synthesizer',
	f60: '/api/v2/nrj8n/browser-actuation-node-r15-openmausbot-bridge',
};

export const BATCH12_SSE_FEATURE: Batch12FeatureKey = 'f60';

export const BATCH12_SSE_ENDPOINT = `${BATCH12_ENDPOINTS.f60}/stream`;

export const BATCH12_FEATURES: readonly Batch12FeatureDefinition[] = [
	{
		key: 'f56',
		code: 'R03-F56',
		label: 'PII / Secret DLP Redaction Pipe',
		endpoint: BATCH12_ENDPOINTS.f56,
		supportsSse: false,
		description:
			'PII and secret DLP scanning, redaction rules, reversible tokenization vaults, and policy bindings.',
	},
	{
		key: 'f57',
		code: 'R03-F57',
		label: 'Real-Time DLQ & Bulk Error Triage',
		endpoint: BATCH12_ENDPOINTS.f57,
		supportsSse: false,
		description:
			'Real-time dead-letter queue routing, error fingerprinting, bulk replay windows, and triage rules.',
	},
	{
		key: 'f58',
		code: 'R03-F58',
		label: 'Distributed Rate-Limit Governor',
		endpoint: BATCH12_ENDPOINTS.f58,
		supportsSse: false,
		description:
			'Distributed token-bucket rate limits, adaptive concurrency caps, and tenant fairness policies.',
	},
	{
		key: 'f59',
		code: 'R03-F59',
		label: 'NL-to-Verified-DAG Synthesizer',
		endpoint: BATCH12_ENDPOINTS.f59,
		supportsSse: false,
		description:
			'Natural-language-to-verified-DAG synthesis pipelines, schema guards, and formal validation profiles.',
	},
	{
		key: 'f60',
		code: 'R03-F60',
		label: 'Browser-Actuation OpenMausBot Bridge',
		endpoint: BATCH12_ENDPOINTS.f60,
		supportsSse: true,
		description:
			'Browser-actuation node configurations for the R15 OpenMausBot bridge with live SSE event streaming.',
	},
] as const;

export interface Batch12AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch12ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch12AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch12Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch12RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch12ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch12RecordStatus;
}

export interface Batch12ListResponse {
	readonly items: readonly Batch12Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch12CreatePayload {
	readonly name: string;
	readonly status?: Batch12RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch12CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch12UpdatePayload {
	readonly name?: string;
	readonly status?: Batch12RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch12RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch12ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch12ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch12ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch12ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch12AuthConfig): Record<string, string> {
	const headers: Record<string, string> = {
		Accept: 'application/json',
	};

	const bearerToken = auth?.bearerToken?.trim();
	if (bearerToken) {
		headers.Authorization = `Bearer ${bearerToken}`;
	}

	const apiKey = auth?.apiKey?.trim();
	if (apiKey) {
		headers['x-api-key'] = apiKey;
	}

	return headers;
}

let idempotencyCounter = 0;

function createIdempotencyKey(feature: Batch12FeatureKey): string {
	const cryptoObj = globalThis.crypto;
	if (cryptoObj && typeof cryptoObj.randomUUID === 'function') {
		return `nrj8n-${feature}-${cryptoObj.randomUUID()}`;
	}
	idempotencyCounter += 1;
	const timestamp = Date.now().toString(36);
	const randomSuffix = Math.floor(Math.random() * 0xffffffff).toString(16);
	return `nrj8n-${feature}-${timestamp}-${idempotencyCounter}-${randomSuffix}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseRetryAfter(headerValue: string | null): number | undefined {
	if (!headerValue) {
		return undefined;
	}
	const parsed = Number.parseInt(headerValue, 10);
	return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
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
			return 'CONFLICT';
		case 429:
			return 'RATE_LIMITED';
		default:
			return `HTTP_${status}`;
	}
}

function defaultErrorMessageForStatus(status: number): string {
	switch (status) {
		case 400:
			return 'Invalid control plane request payload or parameters.';
		case 401:
			return 'Authentication required. Provide a valid bearer token or API key.';
		case 403:
			return 'Access denied for this control plane resource.';
		case 404:
			return 'Requested control plane record was not found.';
		case 409:
			return 'Optimistic lock conflict. Refresh records and retry your update.';
		case 429:
			return 'Rate limit exceeded. Wait before retrying the request.';
		default:
			return `Control plane request failed with status ${status}.`;
	}
}

async function parseErrorResponse(response: Response): Promise<Batch12ApiError> {
	const status = response.status;
	const retryAfterSeconds = parseRetryAfter(response.headers.get('Retry-After'));
	let code = defaultErrorCodeForStatus(status);
	let message = defaultErrorMessageForStatus(status);
	let details: Record<string, unknown> | undefined;

	try {
		const rawBody = await response.text();
		if (rawBody.trim().length > 0) {
			const parsed: unknown = JSON.parse(rawBody);
			if (isRecord(parsed)) {
				if (typeof parsed.code === 'string' && parsed.code.trim().length > 0) {
					code = parsed.code;
				}
				if (typeof parsed.message === 'string' && parsed.message.trim().length > 0) {
					message = parsed.message;
				} else if (typeof parsed.error === 'string' && parsed.error.trim().length > 0) {
					message = parsed.error;
				}
				if (isRecord(parsed.details)) {
					details = parsed.details;
				}
			}
		}
	} catch {
		// Keep default status-derived error details when body is not valid JSON.
	}

	return new Batch12ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch12ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch12Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch12Record[];
		const total = typeof raw.total === 'number' ? raw.total : items.length;
		const nextCursor = typeof raw.nextCursor === 'string' ? raw.nextCursor : null;
		return {
			items,
			total,
			nextCursor,
		};
	}

	return {
		items: [],
		total: 0,
		nextCursor: null,
	};
}

export class ProdBatch12ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch12AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch12ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch12FeatureKey,
		suffixPath?: string,
		query?: Batch12ListOptions,
	): string {
		const endpoint = BATCH12_ENDPOINTS[feature];
		const path = suffixPath ? `${endpoint}/${suffixPath}` : endpoint;
		const params = new URLSearchParams();

		if (query?.limit !== undefined) {
			params.set('limit', String(query.limit));
		}
		if (query?.cursor) {
			params.set('cursor', query.cursor);
		}
		if (query?.status) {
			params.set('status', query.status);
		}

		const queryString = params.toString();
		const suffix = queryString.length > 0 ? `?${queryString}` : '';
		return `${this.baseUrl}${path}${suffix}`;
	}

	getStreamUrl(feature: Batch12FeatureKey = BATCH12_SSE_FEATURE): string {
		if (feature !== BATCH12_SSE_FEATURE) {
			throw new Error(`SSE stream is only supported for ${BATCH12_SSE_FEATURE} (R03-F60).`);
		}
		return `${this.baseUrl}${BATCH12_SSE_ENDPOINT}`;
	}

	async list(
		feature: Batch12FeatureKey,
		options?: Batch12ListOptions,
	): Promise<Batch12ListResponse> {
		const url = this.buildUrl(feature, undefined, options);
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		const body: unknown = await response.json();
		return normalizeListResponse(body);
	}

	async get(feature: Batch12FeatureKey, id: string): Promise<Batch12Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch12Record;
	}

	async create(
		feature: Batch12FeatureKey,
		payload: Batch12CreatePayload,
		options?: Batch12CreateOptions,
	): Promise<Batch12Record> {
		const url = this.buildUrl(feature);
		const idempotencyKey = options?.idempotencyKey?.trim() || createIdempotencyKey(feature);
		const headers: Record<string, string> = {
			...buildAuthHeaders(this.auth),
			'Content-Type': 'application/json',
			'Idempotency-Key': idempotencyKey,
		};

		const response = await this.fetchImpl(url, {
			method: 'POST',
			headers,
			body: JSON.stringify(payload),
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch12Record;
	}

	async update(
		feature: Batch12FeatureKey,
		id: string,
		payload: Batch12UpdatePayload,
	): Promise<Batch12Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers: Record<string, string> = {
			...buildAuthHeaders(this.auth),
			'Content-Type': 'application/json',
			'If-Match': `"${payload.version}"`,
		};

		const response = await this.fetchImpl(url, {
			method: 'PATCH',
			headers,
			body: JSON.stringify(payload),
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch12Record;
	}

	async remove(feature: Batch12FeatureKey, id: string): Promise<Batch12RemoveResponse> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'DELETE',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		if (response.status === 204) {
			return {
				id,
				deleted: true,
			};
		}

		const rawBody = await response.text();
		if (rawBody.trim().length === 0) {
			return {
				id,
				deleted: true,
			};
		}

		const parsed: unknown = JSON.parse(rawBody);
		if (isRecord(parsed)) {
			return {
				id: typeof parsed.id === 'string' ? parsed.id : id,
				deleted: typeof parsed.deleted === 'boolean' ? parsed.deleted : true,
			};
		}

		return {
			id,
			deleted: true,
		};
	}
}
