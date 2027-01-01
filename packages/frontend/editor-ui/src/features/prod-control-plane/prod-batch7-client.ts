export type Batch7FeatureKey = 'f31' | 'f32' | 'f33' | 'f34' | 'f35';

export type Batch7RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export interface Batch7FeatureDefinition {
	readonly key: Batch7FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly aliasEndpoint: string;
	readonly description: string;
}

export const BATCH7_ENDPOINTS: Readonly<Record<Batch7FeatureKey, string>> = {
	f31: '/api/v2/nrj8n/air-gapped-sovereign-docker-helm-bundle',
	f32: '/api/v2/nrj8n/sandboxed-plugin-marketplace-hook-runtime',
	f33: '/api/v2/nrj8n/full-i18n-rtl-regional-compliance-pack',
	f34: '/api/v2/nrj8n/offline-first-responsive-pwa-push-alerts',
	f35: '/api/v2/nrj8n/self-optimizing-autonomous-domain-agent-v2',
};

export const BATCH7_ALIAS_ENDPOINTS: Readonly<Record<Batch7FeatureKey, string>> = {
	f31: '/api/v2/nrj8n/f31-sovereign-bundle',
	f32: '/api/v2/nrj8n/f32-plugin-runtime',
	f33: '/api/v2/nrj8n/f33-i18n-rtl',
	f34: '/api/v2/nrj8n/f34-offline-pwa',
	f35: '/api/v2/nrj8n/f35-autonomous-agent',
};

export const BATCH7_FEATURES: readonly Batch7FeatureDefinition[] = [
	{
		key: 'f31',
		code: 'R03-F31',
		label: 'Air-Gapped Sovereign Docker/Helm Bundle',
		endpoint: BATCH7_ENDPOINTS.f31,
		aliasEndpoint: BATCH7_ALIAS_ENDPOINTS.f31,
		description:
			'Air-gapped sovereign Docker and Helm deployment bundles with offline verification.',
	},
	{
		key: 'f32',
		code: 'R03-F32',
		label: 'Sandboxed Plugin & Marketplace Hook Runtime',
		endpoint: BATCH7_ENDPOINTS.f32,
		aliasEndpoint: BATCH7_ALIAS_ENDPOINTS.f32,
		description: 'Sandboxed plugin execution policies and marketplace lifecycle hook runtimes.',
	},
	{
		key: 'f33',
		code: 'R03-F33',
		label: 'Full i18n, RTL & Regional Compliance Pack',
		endpoint: BATCH7_ENDPOINTS.f33,
		aliasEndpoint: BATCH7_ALIAS_ENDPOINTS.f33,
		description:
			'Internationalization bundles, RTL layout profiles, and regional compliance packs.',
	},
	{
		key: 'f34',
		code: 'R03-F34',
		label: 'Offline-First Responsive PWA & Push Alerts',
		endpoint: BATCH7_ENDPOINTS.f34,
		aliasEndpoint: BATCH7_ALIAS_ENDPOINTS.f34,
		description:
			'Offline-first responsive PWA sync policies and push alert delivery subscriptions.',
	},
	{
		key: 'f35',
		code: 'R03-F35',
		label: 'Self-Optimizing Autonomous Domain Agent v2',
		endpoint: BATCH7_ENDPOINTS.f35,
		aliasEndpoint: BATCH7_ALIAS_ENDPOINTS.f35,
		description: 'Self-optimizing autonomous domain agent v2 profiles, guardrails, and schedules.',
	},
] as const;

export interface Batch7AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch7ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch7AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch7Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch7RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch7ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch7RecordStatus;
}

export interface Batch7ListResponse {
	readonly items: readonly Batch7Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch7CreatePayload {
	readonly name: string;
	readonly status?: Batch7RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch7CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch7UpdatePayload {
	readonly name?: string;
	readonly status?: Batch7RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch7RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch7HealthResponse {
	readonly status: string;
	readonly feature: Batch7FeatureKey;
	readonly timestamp?: string;
	readonly details?: Record<string, unknown>;
}

export interface Batch7ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch7ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch7ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch7ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch7AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch7FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch7ApiError> {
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

	return new Batch7ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch7ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch7Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch7Record[];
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

function normalizeHealthResponse(feature: Batch7FeatureKey, raw: unknown): Batch7HealthResponse {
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

export class ProdBatch7ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch7AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch7ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch7FeatureKey,
		suffixPath?: string,
		query?: Batch7ListOptions,
	): string {
		const endpoint = BATCH7_ENDPOINTS[feature];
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

	async list(feature: Batch7FeatureKey, options?: Batch7ListOptions): Promise<Batch7ListResponse> {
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

	async get(feature: Batch7FeatureKey, id: string): Promise<Batch7Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch7Record;
	}

	async create(
		feature: Batch7FeatureKey,
		payload: Batch7CreatePayload,
		options?: Batch7CreateOptions,
	): Promise<Batch7Record> {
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

		return (await response.json()) as Batch7Record;
	}

	async update(
		feature: Batch7FeatureKey,
		id: string,
		payload: Batch7UpdatePayload,
	): Promise<Batch7Record> {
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

		return (await response.json()) as Batch7Record;
	}

	async remove(feature: Batch7FeatureKey, id: string): Promise<Batch7RemoveResponse> {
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

	async health(feature: Batch7FeatureKey): Promise<Batch7HealthResponse> {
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
