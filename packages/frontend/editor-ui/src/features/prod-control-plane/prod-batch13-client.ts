export type Batch13FeatureKey = 'f61' | 'f62' | 'f63' | 'f64' | 'f65';

export type Batch13RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export type Batch13SseStatus = 'disconnected' | 'connecting' | 'connected' | 'error';

export interface Batch13FeatureDefinition {
	readonly key: Batch13FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly supportsSse: boolean;
	readonly description: string;
}

export const BATCH13_ENDPOINTS: Readonly<Record<Batch13FeatureKey, string>> = {
	f61: '/api/v2/nrj8n/multi-region-data-residency-execution-pinning',
	f62: '/api/v2/nrj8n/streaming-large-file-parquet-csv-zero-oom-iterator',
	f63: '/api/v2/nrj8n/semantic-event-deduplication-idempotency-window',
	f64: '/api/v2/nrj8n/end-to-end-opentelemetry-r07-cost-latency-attribution',
	f65: '/api/v2/nrj8n/automated-schema-drift-detector-self-healing-field-mapper',
};

export const BATCH13_SSE_FEATURE: Batch13FeatureKey = 'f65';

export const BATCH13_SSE_ENDPOINT = `${BATCH13_ENDPOINTS.f65}/stream`;

export const BATCH13_FEATURES: readonly Batch13FeatureDefinition[] = [
	{
		key: 'f61',
		code: 'R03-F61',
		label: 'Multi-Region Data-Residency Pinning',
		endpoint: BATCH13_ENDPOINTS.f61,
		supportsSse: false,
		description:
			'Multi-region data-residency execution pinning policies, sovereign zone routing, and failover boundaries.',
	},
	{
		key: 'f62',
		code: 'R03-F62',
		label: 'Streaming Parquet/CSV Iterator',
		endpoint: BATCH13_ENDPOINTS.f62,
		supportsSse: false,
		description:
			'Streaming large-file and Parquet/CSV zero-OOM iterator profiles, chunk sizing, and backpressure limits.',
	},
	{
		key: 'f63',
		code: 'R03-F63',
		label: 'Semantic Event Deduplication',
		endpoint: BATCH13_ENDPOINTS.f63,
		supportsSse: false,
		description:
			'Semantic event deduplication rules, rolling idempotency windows, and fingerprint retention settings.',
	},
	{
		key: 'f64',
		code: 'R03-F64',
		label: 'OTel & R07 Cost/Latency Attribution',
		endpoint: BATCH13_ENDPOINTS.f64,
		supportsSse: false,
		description:
			'End-to-end OpenTelemetry trace exporters and R07 cost/latency attribution budgets per workflow.',
	},
	{
		key: 'f65',
		code: 'R03-F65',
		label: 'Schema-Drift Self-Healing Mapper',
		endpoint: BATCH13_ENDPOINTS.f65,
		supportsSse: true,
		description:
			'Automated schema-drift detection and self-healing field mapping rules with live SSE event streaming.',
	},
] as const;

export interface Batch13AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch13ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch13AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch13Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch13RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch13ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch13RecordStatus;
}

export interface Batch13ListResponse {
	readonly items: readonly Batch13Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch13CreatePayload {
	readonly name: string;
	readonly status?: Batch13RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch13CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch13UpdatePayload {
	readonly name?: string;
	readonly status?: Batch13RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch13RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch13ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch13ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch13ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch13ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch13AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch13FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch13ApiError> {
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

	return new Batch13ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch13ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch13Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch13Record[];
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

export class ProdBatch13ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch13AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch13ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch13FeatureKey,
		suffixPath?: string,
		query?: Batch13ListOptions,
	): string {
		const endpoint = BATCH13_ENDPOINTS[feature];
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

	getStreamUrl(feature: Batch13FeatureKey = BATCH13_SSE_FEATURE): string {
		if (feature !== BATCH13_SSE_FEATURE) {
			throw new Error(`SSE stream is only supported for ${BATCH13_SSE_FEATURE} (R03-F65).`);
		}
		return `${this.baseUrl}${BATCH13_SSE_ENDPOINT}`;
	}

	async list(
		feature: Batch13FeatureKey,
		options?: Batch13ListOptions,
	): Promise<Batch13ListResponse> {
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

	async get(feature: Batch13FeatureKey, id: string): Promise<Batch13Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch13Record;
	}

	async create(
		feature: Batch13FeatureKey,
		payload: Batch13CreatePayload,
		options?: Batch13CreateOptions,
	): Promise<Batch13Record> {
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

		return (await response.json()) as Batch13Record;
	}

	async update(
		feature: Batch13FeatureKey,
		id: string,
		payload: Batch13UpdatePayload,
	): Promise<Batch13Record> {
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

		return (await response.json()) as Batch13Record;
	}

	async remove(feature: Batch13FeatureKey, id: string): Promise<Batch13RemoveResponse> {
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
