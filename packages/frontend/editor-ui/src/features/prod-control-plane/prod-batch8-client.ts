export type Batch8FeatureKey = 'f36' | 'f37' | 'f38' | 'f39' | 'f40';

export type Batch8RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export interface Batch8FeatureDefinition {
	readonly key: Batch8FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly aliasEndpoint: string;
	readonly description: string;
}

export const BATCH8_ENDPOINTS: Readonly<Record<Batch8FeatureKey, string>> = {
	f36: '/api/v2/nrj8n/active-active-multi-region-geo-replication',
	f37: '/api/v2/nrj8n/cross-org-federated-sharing-data-marketplace',
	f38: '/api/v2/nrj8n/standalone-web-application',
	f39: '/api/v2/nrj8n/standalone-desktop-application',
	f40: '/api/v2/nrj8n/final-platform-integration',
};

export const BATCH8_ALIAS_ENDPOINTS: Readonly<Record<Batch8FeatureKey, string>> = {
	f36: '/api/v2/nrj8n/f36-geo-replication',
	f37: '/api/v2/nrj8n/f37-federated-sharing',
	f38: '/api/v2/nrj8n/f38-standalone-web',
	f39: '/api/v2/nrj8n/f39-standalone-desktop',
	f40: '/api/v2/nrj8n/f40-platform-integration',
};

export const BATCH8_FEATURES: readonly Batch8FeatureDefinition[] = [
	{
		key: 'f36',
		code: 'R03-F36',
		label: 'Active-Active Multi-Region Geo-Replication',
		endpoint: BATCH8_ENDPOINTS.f36,
		aliasEndpoint: BATCH8_ALIAS_ENDPOINTS.f36,
		description:
			'Active-active multi-region geo-replication topologies, conflict policies, and failover rules.',
	},
	{
		key: 'f37',
		code: 'R03-F37',
		label: 'Cross-Org Federated Sharing & Data Marketplace',
		endpoint: BATCH8_ENDPOINTS.f37,
		aliasEndpoint: BATCH8_ALIAS_ENDPOINTS.f37,
		description:
			'Cross-organization federated sharing agreements, access scopes, and data marketplace listings.',
	},
	{
		key: 'f38',
		code: 'R03-F38',
		label: 'Standalone Web Application',
		endpoint: BATCH8_ENDPOINTS.f38,
		aliasEndpoint: BATCH8_ALIAS_ENDPOINTS.f38,
		description:
			'Standalone web application deployment manifests, routing configs, and runtime settings.',
	},
	{
		key: 'f39',
		code: 'R03-F39',
		label: 'Standalone Desktop Application',
		endpoint: BATCH8_ENDPOINTS.f39,
		aliasEndpoint: BATCH8_ALIAS_ENDPOINTS.f39,
		description:
			'Standalone desktop application release channels, signing profiles, and auto-update policies.',
	},
	{
		key: 'f40',
		code: 'R03-F40',
		label: 'Final Platform Integration',
		endpoint: BATCH8_ENDPOINTS.f40,
		aliasEndpoint: BATCH8_ALIAS_ENDPOINTS.f40,
		description:
			'Final platform integration checks, cross-module wiring manifests, and readiness gates.',
	},
] as const;

export interface Batch8AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch8ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch8AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch8Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch8RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch8ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch8RecordStatus;
}

export interface Batch8ListResponse {
	readonly items: readonly Batch8Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch8CreatePayload {
	readonly name: string;
	readonly status?: Batch8RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch8CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch8UpdatePayload {
	readonly name?: string;
	readonly status?: Batch8RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch8RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch8HealthResponse {
	readonly status: string;
	readonly feature: Batch8FeatureKey;
	readonly timestamp?: string;
	readonly details?: Record<string, unknown>;
}

export interface Batch8ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch8ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch8ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch8ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch8AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch8FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch8ApiError> {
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

	return new Batch8ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch8ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch8Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch8Record[];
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

function normalizeHealthResponse(feature: Batch8FeatureKey, raw: unknown): Batch8HealthResponse {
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

export class ProdBatch8ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch8AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch8ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch8FeatureKey,
		suffixPath?: string,
		query?: Batch8ListOptions,
	): string {
		const endpoint = BATCH8_ENDPOINTS[feature];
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

	async list(feature: Batch8FeatureKey, options?: Batch8ListOptions): Promise<Batch8ListResponse> {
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

	async get(feature: Batch8FeatureKey, id: string): Promise<Batch8Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch8Record;
	}

	async create(
		feature: Batch8FeatureKey,
		payload: Batch8CreatePayload,
		options?: Batch8CreateOptions,
	): Promise<Batch8Record> {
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

		return (await response.json()) as Batch8Record;
	}

	async update(
		feature: Batch8FeatureKey,
		id: string,
		payload: Batch8UpdatePayload,
	): Promise<Batch8Record> {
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

		return (await response.json()) as Batch8Record;
	}

	async remove(feature: Batch8FeatureKey, id: string): Promise<Batch8RemoveResponse> {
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

	async health(feature: Batch8FeatureKey): Promise<Batch8HealthResponse> {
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
