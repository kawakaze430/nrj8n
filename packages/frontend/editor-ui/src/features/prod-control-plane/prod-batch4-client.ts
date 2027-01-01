export type Batch4FeatureKey = 'f16' | 'f17' | 'f18' | 'f19' | 'f20';

export type Batch4RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export interface Batch4FeatureDefinition {
	readonly key: Batch4FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly description: string;
}

export const BATCH4_ENDPOINTS: Readonly<Record<Batch4FeatureKey, string>> = {
	f16: '/api/v2/nrj8n/frozen-v1-0-openapi-grpc-typed-client-sdks',
	f17: '/api/v2/nrj8n/postgres-object-store-partitioning-backup',
	f18: '/api/v2/nrj8n/r08-zero-knowledge-e2ee-sensitive-vault-mode',
	f19: '/api/v2/nrj8n/zero-friction-importer-interactive-templates',
	f20: '/api/v2/nrj8n/stripe-usage-metering-self-serve-billing',
};

export const BATCH4_FEATURES: readonly Batch4FeatureDefinition[] = [
	{
		key: 'f16',
		code: 'R03-F16',
		label: 'OpenAPI & gRPC Typed SDKs',
		endpoint: BATCH4_ENDPOINTS.f16,
		description: 'Frozen v1.0 OpenAPI/gRPC contracts and generated typed client SDK releases.',
	},
	{
		key: 'f17',
		code: 'R03-F17',
		label: 'Postgres Partitioning & Backup',
		endpoint: BATCH4_ENDPOINTS.f17,
		description: 'PostgreSQL table partitioning schedules and object-store backup policies.',
	},
	{
		key: 'f18',
		code: 'R03-F18',
		label: 'Zero-Knowledge E2EE Vault',
		endpoint: BATCH4_ENDPOINTS.f18,
		description: 'Zero-knowledge end-to-end encrypted vault policies and key rotation rules.',
	},
	{
		key: 'f19',
		code: 'R03-F19',
		label: 'Importer & Interactive Templates',
		endpoint: BATCH4_ENDPOINTS.f19,
		description: 'Zero-friction workflow importers and interactive starter template registries.',
	},
	{
		key: 'f20',
		code: 'R03-F20',
		label: 'Stripe Metering & Billing',
		endpoint: BATCH4_ENDPOINTS.f20,
		description: 'Stripe usage metering pipelines and self-serve subscription billing plans.',
	},
] as const;

export interface Batch4AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch4ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch4AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch4Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch4RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch4ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch4RecordStatus;
}

export interface Batch4ListResponse {
	readonly items: readonly Batch4Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch4CreatePayload {
	readonly name: string;
	readonly status?: Batch4RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch4CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch4UpdatePayload {
	readonly name?: string;
	readonly status?: Batch4RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch4RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch4HealthResponse {
	readonly status: string;
	readonly feature: Batch4FeatureKey;
	readonly timestamp?: string;
	readonly details?: Record<string, unknown>;
}

export interface Batch4ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch4ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch4ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch4ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch4AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch4FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch4ApiError> {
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

	return new Batch4ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch4ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch4Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch4Record[];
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

function normalizeHealthResponse(feature: Batch4FeatureKey, raw: unknown): Batch4HealthResponse {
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

export class ProdBatch4ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch4AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch4ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch4FeatureKey,
		suffixPath?: string,
		query?: Batch4ListOptions,
	): string {
		const endpoint = BATCH4_ENDPOINTS[feature];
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

	async list(feature: Batch4FeatureKey, options?: Batch4ListOptions): Promise<Batch4ListResponse> {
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
		feature: Batch4FeatureKey,
		payload: Batch4CreatePayload,
		options?: Batch4CreateOptions,
	): Promise<Batch4Record> {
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

		return (await response.json()) as Batch4Record;
	}

	async update(
		feature: Batch4FeatureKey,
		id: string,
		payload: Batch4UpdatePayload,
	): Promise<Batch4Record> {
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

		return (await response.json()) as Batch4Record;
	}

	async remove(feature: Batch4FeatureKey, id: string): Promise<Batch4RemoveResponse> {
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

	async health(feature: Batch4FeatureKey): Promise<Batch4HealthResponse> {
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
