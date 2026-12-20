export type Batch5FeatureKey = 'f21' | 'f22' | 'f23' | 'f24' | 'f25';

export type Batch5RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export interface Batch5FeatureDefinition {
	readonly key: Batch5FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly aliasEndpoint: string;
	readonly description: string;
}

export const BATCH5_ENDPOINTS: Readonly<Record<Batch5FeatureKey, string>> = {
	f21: '/api/v2/nrj8n/edge-caching-streaming-latency-optimization',
	f22: '/api/v2/nrj8n/r11-crdt-multiplayer-co-editing-presence',
	f23: '/api/v2/nrj8n/r37-embedded-analytics-executive-dashboards',
	f24: '/api/v2/nrj8n/r01-deterministic-pdf-branded-report-export',
	f25: '/api/v2/nrj8n/r16-feature-flags-controlled-rollout-sdk',
};

export const BATCH5_ALIAS_ENDPOINTS: Readonly<Record<Batch5FeatureKey, string>> = {
	f21: '/api/v2/nrj8n/f21-edge-caching',
	f22: '/api/v2/nrj8n/f22-crdt-presence',
	f23: '/api/v2/nrj8n/f23-embedded-analytics',
	f24: '/api/v2/nrj8n/f24-pdf-export',
	f25: '/api/v2/nrj8n/f25-feature-flags',
};

export const BATCH5_FEATURES: readonly Batch5FeatureDefinition[] = [
	{
		key: 'f21',
		code: 'R03-F21',
		label: 'Edge Caching & Streaming',
		endpoint: BATCH5_ENDPOINTS.f21,
		aliasEndpoint: BATCH5_ALIAS_ENDPOINTS.f21,
		description: 'Edge caching rules, streaming responses, and latency optimization policies.',
	},
	{
		key: 'f22',
		code: 'R03-F22',
		label: 'CRDT Multiplayer & Presence',
		endpoint: BATCH5_ENDPOINTS.f22,
		aliasEndpoint: BATCH5_ALIAS_ENDPOINTS.f22,
		description: 'R11 CRDT multiplayer co-editing rooms, sync checkpoints, and presence state.',
	},
	{
		key: 'f23',
		code: 'R03-F23',
		label: 'Embedded Analytics & Dashboards',
		endpoint: BATCH5_ENDPOINTS.f23,
		aliasEndpoint: BATCH5_ALIAS_ENDPOINTS.f23,
		description: 'R37 embedded analytics views and executive dashboard metric configurations.',
	},
	{
		key: 'f24',
		code: 'R03-F24',
		label: 'Deterministic PDF Export',
		endpoint: BATCH5_ENDPOINTS.f24,
		aliasEndpoint: BATCH5_ALIAS_ENDPOINTS.f24,
		description: 'R01 deterministic PDF rendering jobs and branded report export templates.',
	},
	{
		key: 'f25',
		code: 'R03-F25',
		label: 'Feature Flags & Rollout SDK',
		endpoint: BATCH5_ENDPOINTS.f25,
		aliasEndpoint: BATCH5_ALIAS_ENDPOINTS.f25,
		description: 'R16 feature flags, targeting rules, and controlled rollout SDK definitions.',
	},
] as const;

export interface Batch5AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch5ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch5AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch5Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch5RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch5ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch5RecordStatus;
}

export interface Batch5ListResponse {
	readonly items: readonly Batch5Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch5CreatePayload {
	readonly name: string;
	readonly status?: Batch5RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch5CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch5UpdatePayload {
	readonly name?: string;
	readonly status?: Batch5RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch5RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch5HealthResponse {
	readonly status: string;
	readonly feature: Batch5FeatureKey;
	readonly timestamp?: string;
	readonly details?: Record<string, unknown>;
}

export interface Batch5ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch5ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch5ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch5ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch5AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch5FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch5ApiError> {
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

	return new Batch5ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch5ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch5Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch5Record[];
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

function normalizeHealthResponse(feature: Batch5FeatureKey, raw: unknown): Batch5HealthResponse {
	if (isRecord(raw)) {
		return {
			status: typeof raw.status === 'string' && raw.status.trim().length > 0 ? raw.status : 'ok',
			feature,
			timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : undefined,
			details: isRecord(raw.details) ? raw.details : undefined,
		};
	}

	return {
		status: 'ok',
		feature,
	};
}

export class ProdBatch5ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch5AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch5ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch5FeatureKey,
		suffixPath?: string,
		query?: Batch5ListOptions,
	): string {
		const endpoint = BATCH5_ENDPOINTS[feature];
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

	async list(feature: Batch5FeatureKey, options?: Batch5ListOptions): Promise<Batch5ListResponse> {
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

	async get(feature: Batch5FeatureKey, id: string): Promise<Batch5Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch5Record;
	}

	async create(
		feature: Batch5FeatureKey,
		payload: Batch5CreatePayload,
		options?: Batch5CreateOptions,
	): Promise<Batch5Record> {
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

		return (await response.json()) as Batch5Record;
	}

	async update(
		feature: Batch5FeatureKey,
		id: string,
		payload: Batch5UpdatePayload,
	): Promise<Batch5Record> {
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

		return (await response.json()) as Batch5Record;
	}

	async remove(feature: Batch5FeatureKey, id: string): Promise<Batch5RemoveResponse> {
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

	async health(feature: Batch5FeatureKey): Promise<Batch5HealthResponse> {
		const url = this.buildUrl(feature, 'health');
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		const rawBody = await response.text();
		if (rawBody.trim().length === 0) {
			return {
				status: 'ok',
				feature,
			};
		}

		const parsed: unknown = JSON.parse(rawBody);
		return normalizeHealthResponse(feature, parsed);
	}
}
