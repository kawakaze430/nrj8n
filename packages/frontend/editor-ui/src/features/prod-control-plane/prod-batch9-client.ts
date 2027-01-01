export type Batch9FeatureKey = 'f41' | 'f42' | 'f43' | 'f44' | 'f45';

export type Batch9RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export interface Batch9FeatureDefinition {
	readonly key: Batch9FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly aliasEndpoint: string;
	readonly description: string;
}

export const BATCH9_ENDPOINTS: Readonly<Record<Batch9FeatureKey, string>> = {
	f41: '/api/v2/nrj8n/event-sourced-durable-execution-step-checkpointing',
	f42: '/api/v2/nrj8n/cached-llm-deterministic-replay-time-travel-debugger',
	f43: '/api/v2/nrj8n/zero-trust-per-step-capability-scoped-credentials',
	f44: '/api/v2/nrj8n/runtime-runaway-loop-dollar-token-circuit-breaker',
	f45: '/api/v2/nrj8n/wasmtime-gvisor-isolated-multi-tenant-code-nodes',
};

export const BATCH9_ALIAS_ENDPOINTS: Readonly<Record<Batch9FeatureKey, string>> = {
	f41: '/api/v2/nrj8n/f41-durable-execution',
	f42: '/api/v2/nrj8n/f42-llm-replay',
	f43: '/api/v2/nrj8n/f43-capability-credentials',
	f44: '/api/v2/nrj8n/f44-runaway-breaker',
	f45: '/api/v2/nrj8n/f45-code-sandboxes',
};

export const BATCH9_FEATURES: readonly Batch9FeatureDefinition[] = [
	{
		key: 'f41',
		code: 'R03-F41',
		label: 'Event-Sourced Durable Execution & Step Checkpointing',
		endpoint: BATCH9_ENDPOINTS.f41,
		aliasEndpoint: BATCH9_ALIAS_ENDPOINTS.f41,
		description:
			'Event-sourced durable execution journals, step checkpoint snapshots, and recovery policies.',
	},
	{
		key: 'f42',
		code: 'R03-F42',
		label: 'Cached-LLM Deterministic Replay & Time-Travel Debugger',
		endpoint: BATCH9_ENDPOINTS.f42,
		aliasEndpoint: BATCH9_ALIAS_ENDPOINTS.f42,
		description:
			'Cached LLM response cassettes, deterministic replay sessions, and time-travel breakpoints.',
	},
	{
		key: 'f43',
		code: 'R03-F43',
		label: 'Zero-Trust Per-Step Capability-Scoped Credentials',
		endpoint: BATCH9_ENDPOINTS.f43,
		aliasEndpoint: BATCH9_ALIAS_ENDPOINTS.f43,
		description:
			'Zero-trust per-step capability tokens, credential scoping grants, and TTL rotation rules.',
	},
	{
		key: 'f44',
		code: 'R03-F44',
		label: 'Runtime Runaway-Loop & Dollar/Token Circuit Breaker',
		endpoint: BATCH9_ENDPOINTS.f44,
		aliasEndpoint: BATCH9_ALIAS_ENDPOINTS.f44,
		description:
			'Runaway-loop guards, dollar and token budget ceilings, and automated trip policies.',
	},
	{
		key: 'f45',
		code: 'R03-F45',
		label: 'Wasmtime / gVisor Isolated Multi-Tenant Code Nodes',
		endpoint: BATCH9_ENDPOINTS.f45,
		aliasEndpoint: BATCH9_ALIAS_ENDPOINTS.f45,
		description:
			'Wasmtime and gVisor sandbox profiles, memory/CPU quotas, and multi-tenant isolation gates.',
	},
] as const;

export interface Batch9AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch9ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch9AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch9Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch9RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch9ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch9RecordStatus;
}

export interface Batch9ListResponse {
	readonly items: readonly Batch9Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch9CreatePayload {
	readonly name: string;
	readonly status?: Batch9RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch9CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch9UpdatePayload {
	readonly name?: string;
	readonly status?: Batch9RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch9RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch9HealthResponse {
	readonly status: string;
	readonly feature: Batch9FeatureKey;
	readonly timestamp?: string;
	readonly details?: Record<string, unknown>;
}

export interface Batch9ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch9ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch9ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch9ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch9AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch9FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch9ApiError> {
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

	return new Batch9ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch9ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch9Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch9Record[];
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

function normalizeHealthResponse(feature: Batch9FeatureKey, raw: unknown): Batch9HealthResponse {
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

export class ProdBatch9ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch9AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch9ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch9FeatureKey,
		suffixPath?: string,
		query?: Batch9ListOptions,
	): string {
		const endpoint = BATCH9_ENDPOINTS[feature];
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

	async list(feature: Batch9FeatureKey, options?: Batch9ListOptions): Promise<Batch9ListResponse> {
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

	async get(feature: Batch9FeatureKey, id: string): Promise<Batch9Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch9Record;
	}

	async create(
		feature: Batch9FeatureKey,
		payload: Batch9CreatePayload,
		options?: Batch9CreateOptions,
	): Promise<Batch9Record> {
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

		return (await response.json()) as Batch9Record;
	}

	async update(
		feature: Batch9FeatureKey,
		id: string,
		payload: Batch9UpdatePayload,
	): Promise<Batch9Record> {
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

		return (await response.json()) as Batch9Record;
	}

	async remove(feature: Batch9FeatureKey, id: string): Promise<Batch9RemoveResponse> {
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

	async health(feature: Batch9FeatureKey): Promise<Batch9HealthResponse> {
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
