export type Batch15FeatureKey = 'f71' | 'f72' | 'f73' | 'f74' | 'f75';

export type Batch15RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export type Batch15SseStatus = 'disconnected' | 'connecting' | 'connected' | 'error';

export interface Batch15FeatureDefinition {
	readonly key: Batch15FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly supportsSse: boolean;
	readonly description: string;
}

export const BATCH15_ENDPOINTS: Readonly<Record<Batch15FeatureKey, string>> = {
	f71: '/api/v2/nrj8n/webhook-mock-capture-contract-fuzzing-sandbox',
	f72: '/api/v2/nrj8n/real-time-backpressure-tenant-fair-share-queueing',
	f73: '/api/v2/nrj8n/automated-workflow-documentation-runbook-generator',
	f74: '/api/v2/nrj8n/bidirectional-erp-accounting-idempotent-ledger-sync-kit',
	f75: '/api/v2/nrj8n/visual-edge-function-trigger-sub20ms-webhook-responder',
};

export const BATCH15_SSE_FEATURE: Batch15FeatureKey = 'f75';

export const BATCH15_SSE_ENDPOINT = `${BATCH15_ENDPOINTS.f75}/stream`;

export const BATCH15_FEATURES: readonly Batch15FeatureDefinition[] = [
	{
		key: 'f71',
		code: 'R03-F71',
		label: 'Webhook Contract Fuzzer',
		endpoint: BATCH15_ENDPOINTS.f71,
		supportsSse: false,
		description:
			'Webhook mock capture, contract replay, and schema-aware fuzzing sandbox configurations.',
	},
	{
		key: 'f72',
		code: 'R03-F72',
		label: 'Fair-Share Queue Scheduler',
		endpoint: BATCH15_ENDPOINTS.f72,
		supportsSse: false,
		description:
			'Real-time backpressure controls and tenant fair-share queueing policies for burst isolation.',
	},
	{
		key: 'f73',
		code: 'R03-F73',
		label: 'Workflow Runbook Generator',
		endpoint: BATCH15_ENDPOINTS.f73,
		supportsSse: false,
		description:
			'Automated workflow documentation, dependency graphs, and operational runbook generation rules.',
	},
	{
		key: 'f74',
		code: 'R03-F74',
		label: 'ERP Idempotent Ledger Sync',
		endpoint: BATCH15_ENDPOINTS.f74,
		supportsSse: false,
		description:
			'Bidirectional ERP accounting sync profiles with idempotent ledger reconciliation guarantees.',
	},
	{
		key: 'f75',
		code: 'R03-F75',
		label: 'Edge Webhook Responder',
		endpoint: BATCH15_ENDPOINTS.f75,
		supportsSse: true,
		description:
			'Visual edge function triggers for sub-20ms webhook responses with live SSE event streaming.',
	},
] as const;

export interface Batch15AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch15ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch15AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch15Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch15RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch15ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch15RecordStatus;
}

export interface Batch15ListResponse {
	readonly items: readonly Batch15Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch15CreatePayload {
	readonly name: string;
	readonly status?: Batch15RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch15CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch15UpdatePayload {
	readonly name?: string;
	readonly status?: Batch15RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch15RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch15ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch15ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch15ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch15ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch15AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch15FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch15ApiError> {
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

	return new Batch15ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch15ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch15Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch15Record[];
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

export class ProdBatch15ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch15AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch15ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch15FeatureKey,
		suffixPath?: string,
		query?: Batch15ListOptions,
	): string {
		const endpoint = BATCH15_ENDPOINTS[feature];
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

	getStreamUrl(feature: Batch15FeatureKey = BATCH15_SSE_FEATURE): string {
		if (feature !== BATCH15_SSE_FEATURE) {
			throw new Error(`SSE stream is only supported for ${BATCH15_SSE_FEATURE} (R03-F75).`);
		}
		return `${this.baseUrl}${BATCH15_SSE_ENDPOINT}`;
	}

	async list(
		feature: Batch15FeatureKey,
		options?: Batch15ListOptions,
	): Promise<Batch15ListResponse> {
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

	async get(feature: Batch15FeatureKey, id: string): Promise<Batch15Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch15Record;
	}

	async create(
		feature: Batch15FeatureKey,
		payload: Batch15CreatePayload,
		options?: Batch15CreateOptions,
	): Promise<Batch15Record> {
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

		return (await response.json()) as Batch15Record;
	}

	async update(
		feature: Batch15FeatureKey,
		id: string,
		payload: Batch15UpdatePayload,
	): Promise<Batch15Record> {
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

		return (await response.json()) as Batch15Record;
	}

	async remove(feature: Batch15FeatureKey, id: string): Promise<Batch15RemoveResponse> {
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
