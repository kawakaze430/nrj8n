export type Batch3FeatureKey = 'f11' | 'f12' | 'f13' | 'f14' | 'f15';

export type Batch3RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export interface Batch3FeatureDefinition {
	readonly key: Batch3FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly description: string;
}

export const BATCH3_FEATURES: readonly Batch3FeatureDefinition[] = [
	{
		key: 'f11',
		code: 'R03-F11',
		label: 'Telemetry & Usage Metering',
		endpoint: '/api/v2/nrj8n/r07-telemetry-error-usage-metering-hook',
		description: 'Error telemetry, execution metering hooks, and usage aggregation rules.',
	},
	{
		key: 'f12',
		code: 'R03-F12',
		label: 'Typed MCP Tool Schema Contract',
		endpoint: '/api/v2/nrj8n/typed-mcp-server-tool-schema-contract',
		description: 'Typed Model Context Protocol server tool schemas and contract definitions.',
	},
	{
		key: 'f13',
		code: 'R03-F13',
		label: 'CloudEvents Durable Bridge',
		endpoint: '/api/v2/nrj8n/r03-cloudevents-durable-workflow-bridge',
		description: 'CloudEvents ingestion routes and durable workflow bridge bindings.',
	},
	{
		key: 'f14',
		code: 'R03-F14',
		label: 'Hybrid Lexical-Vector Search',
		endpoint: '/api/v2/nrj8n/r24-hybrid-lexical-vector-search-adapter',
		description: 'Hybrid BM25 lexical and vector search adapter index configurations.',
	},
	{
		key: 'f15',
		code: 'R03-F15',
		label: 'Contract & Load CI Regression Suite',
		endpoint: '/api/v2/nrj8n/automated-contract-load-regression-ci-suite',
		description: 'Automated contract, load, and regression CI verification suites.',
	},
] as const;

export const BATCH3_FEATURE_ENDPOINTS: Readonly<Record<Batch3FeatureKey, string>> = {
	f11: '/api/v2/nrj8n/r07-telemetry-error-usage-metering-hook',
	f12: '/api/v2/nrj8n/typed-mcp-server-tool-schema-contract',
	f13: '/api/v2/nrj8n/r03-cloudevents-durable-workflow-bridge',
	f14: '/api/v2/nrj8n/r24-hybrid-lexical-vector-search-adapter',
	f15: '/api/v2/nrj8n/automated-contract-load-regression-ci-suite',
};

export interface Batch3AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch3ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch3AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch3Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch3RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch3ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch3RecordStatus;
}

export interface Batch3ListResponse {
	readonly items: readonly Batch3Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch3CreatePayload {
	readonly name: string;
	readonly status?: Batch3RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch3CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch3UpdatePayload {
	readonly name?: string;
	readonly status?: Batch3RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch3RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch3ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch3ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch3ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch3ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch3AuthConfig): Record<string, string> {
	const headers: Record<string, string> = {
		Accept: 'application/json',
	};

	const bearerToken = auth?.bearerToken?.trim();
	if (bearerToken) {
		headers.Authorization = `Bearer ${bearerToken}`;
	}

	const apiKey = auth?.apiKey?.trim();
	if (apiKey) {
		headers['X-API-Key'] = apiKey;
	}

	return headers;
}

let idempotencyCounter = 0;

function createIdempotencyKey(feature: Batch3FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch3ApiError> {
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

	return new Batch3ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch3ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch3Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch3Record[];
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

export class Batch3ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch3AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch3ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(feature: Batch3FeatureKey, id?: string, query?: Batch3ListOptions): string {
		const endpoint = BATCH3_FEATURE_ENDPOINTS[feature];
		const path = id ? `${endpoint}/${encodeURIComponent(id)}` : endpoint;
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

	async list(feature: Batch3FeatureKey, options?: Batch3ListOptions): Promise<Batch3ListResponse> {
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

	async create(
		feature: Batch3FeatureKey,
		payload: Batch3CreatePayload,
		options?: Batch3CreateOptions,
	): Promise<Batch3Record> {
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

		return (await response.json()) as Batch3Record;
	}

	async update(
		feature: Batch3FeatureKey,
		id: string,
		payload: Batch3UpdatePayload,
	): Promise<Batch3Record> {
		const url = this.buildUrl(feature, id);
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

		return (await response.json()) as Batch3Record;
	}

	async remove(feature: Batch3FeatureKey, id: string): Promise<Batch3RemoveResponse> {
		const url = this.buildUrl(feature, id);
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
