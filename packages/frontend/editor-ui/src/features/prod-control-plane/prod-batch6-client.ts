export type Batch6FeatureKey = 'f26' | 'f27' | 'f28' | 'f29' | 'f30';

export type Batch6RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export interface Batch6FeatureDefinition {
	readonly key: Batch6FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly aliasEndpoint: string;
	readonly description: string;
}

export const BATCH6_ENDPOINTS: Readonly<Record<Batch6FeatureKey, string>> = {
	f26: '/api/v2/nrj8n/r25-branded-email-edge-inbound-reply-pipe',
	f27: '/api/v2/nrj8n/sso-saml-oidc-scim-immutable-audit-log',
	f28: '/api/v2/nrj8n/r42-lightrag-multi-hop-context-enrichment',
	f29: '/api/v2/nrj8n/r02-multilingual-tts-r10-voice-command-mode',
	f30: '/api/v2/nrj8n/r34-neural-ocr-r43-attachment-ingestion',
};

export const BATCH6_ALIAS_ENDPOINTS: Readonly<Record<Batch6FeatureKey, string>> = {
	f26: '/api/v2/nrj8n/f26-branded-email',
	f27: '/api/v2/nrj8n/f27-sso-scim-audit',
	f28: '/api/v2/nrj8n/f28-lightrag-graph',
	f29: '/api/v2/nrj8n/f29-voice-tts',
	f30: '/api/v2/nrj8n/f30-neural-ocr',
};

export const BATCH6_FEATURES: readonly Batch6FeatureDefinition[] = [
	{
		key: 'f26',
		code: 'R03-F26',
		label: 'Branded Email Edge & Inbound Pipe',
		endpoint: BATCH6_ENDPOINTS.f26,
		aliasEndpoint: BATCH6_ALIAS_ENDPOINTS.f26,
		description: 'R25 branded outbound email edge routing and inbound reply ingestion pipelines.',
	},
	{
		key: 'f27',
		code: 'R03-F27',
		label: 'SSO, SCIM & Immutable Audit Log',
		endpoint: BATCH6_ENDPOINTS.f27,
		aliasEndpoint: BATCH6_ALIAS_ENDPOINTS.f27,
		description: 'SAML/OIDC SSO identity providers, SCIM directory sync, and immutable audit logs.',
	},
	{
		key: 'f28',
		code: 'R03-F28',
		label: 'LightRAG Multi-Hop Context',
		endpoint: BATCH6_ENDPOINTS.f28,
		aliasEndpoint: BATCH6_ALIAS_ENDPOINTS.f28,
		description: 'R42 LightRAG knowledge graph indexing and multi-hop context enrichment policies.',
	},
	{
		key: 'f29',
		code: 'R03-F29',
		label: 'Multilingual TTS & Voice Mode',
		endpoint: BATCH6_ENDPOINTS.f29,
		aliasEndpoint: BATCH6_ALIAS_ENDPOINTS.f29,
		description: 'R02 multilingual text-to-speech profiles and R10 voice command mode settings.',
	},
	{
		key: 'f30',
		code: 'R03-F30',
		label: 'Neural OCR & Attachment Ingestion',
		endpoint: BATCH6_ENDPOINTS.f30,
		aliasEndpoint: BATCH6_ALIAS_ENDPOINTS.f30,
		description: 'R34 neural OCR extraction pipelines and R43 attachment ingestion processors.',
	},
] as const;

export interface Batch6AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch6ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch6AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch6Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch6RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch6ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch6RecordStatus;
}

export interface Batch6ListResponse {
	readonly items: readonly Batch6Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch6CreatePayload {
	readonly name: string;
	readonly status?: Batch6RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch6CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch6UpdatePayload {
	readonly name?: string;
	readonly status?: Batch6RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch6RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch6HealthResponse {
	readonly status: string;
	readonly feature: Batch6FeatureKey;
	readonly timestamp?: string;
	readonly details?: Record<string, unknown>;
}

export interface Batch6ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch6ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch6ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch6ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch6AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch6FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch6ApiError> {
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

	return new Batch6ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch6ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch6Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch6Record[];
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

function normalizeHealthResponse(feature: Batch6FeatureKey, raw: unknown): Batch6HealthResponse {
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

export class ProdBatch6ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch6AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch6ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch6FeatureKey,
		suffixPath?: string,
		query?: Batch6ListOptions,
	): string {
		const endpoint = BATCH6_ENDPOINTS[feature];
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

	async list(feature: Batch6FeatureKey, options?: Batch6ListOptions): Promise<Batch6ListResponse> {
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

	async get(feature: Batch6FeatureKey, id: string): Promise<Batch6Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch6Record;
	}

	async create(
		feature: Batch6FeatureKey,
		payload: Batch6CreatePayload,
		options?: Batch6CreateOptions,
	): Promise<Batch6Record> {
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

		return (await response.json()) as Batch6Record;
	}

	async update(
		feature: Batch6FeatureKey,
		id: string,
		payload: Batch6UpdatePayload,
	): Promise<Batch6Record> {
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

		return (await response.json()) as Batch6Record;
	}

	async remove(feature: Batch6FeatureKey, id: string): Promise<Batch6RemoveResponse> {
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

	async health(feature: Batch6FeatureKey): Promise<Batch6HealthResponse> {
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
