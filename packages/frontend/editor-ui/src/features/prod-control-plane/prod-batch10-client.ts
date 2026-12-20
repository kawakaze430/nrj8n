export type Batch10FeatureKey = 'f46' | 'f47' | 'f48' | 'f49' | 'f50';

export type Batch10RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export interface Batch10FeatureDefinition {
	readonly key: Batch10FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly aliasEndpoint: string;
	readonly description: string;
}

export const BATCH10_ENDPOINTS: Readonly<Record<Batch10FeatureKey, string>> = {
	f46: '/api/v2/nrj8n/shadow-mode-production-replay-prompt-model-eval-diff',
	f47: '/api/v2/nrj8n/deterministic-first-ai-cost-compiler-llm-regex-slm',
	f48: '/api/v2/nrj8n/first-class-typed-mcp-server-client-nodes',
	f49: '/api/v2/nrj8n/tier-1-certified-connector-matrix-health-telemetry',
	f50: '/api/v2/nrj8n/unified-cloudevents-portfolio-event-bus',
};

export const BATCH10_ALIAS_ENDPOINTS: Readonly<Record<Batch10FeatureKey, string>> = {
	f46: '/api/v2/nrj8n/f46-shadow-eval',
	f47: '/api/v2/nrj8n/f47-ai-cost-compiler',
	f48: '/api/v2/nrj8n/f48-mcp-typed-nodes',
	f49: '/api/v2/nrj8n/f49-tier1-connectors',
	f50: '/api/v2/nrj8n/f50-cloudevents-bus',
};

export const BATCH10_FEATURES: readonly Batch10FeatureDefinition[] = [
	{
		key: 'f46',
		code: 'R03-F46',
		label: 'Shadow-Mode Production Replay & Prompt/Model Eval Diff',
		endpoint: BATCH10_ENDPOINTS.f46,
		aliasEndpoint: BATCH10_ALIAS_ENDPOINTS.f46,
		description:
			'Shadow-mode production traffic replay, prompt/model evaluation diffs, and regression gates.',
	},
	{
		key: 'f47',
		code: 'R03-F47',
		label: 'Deterministic-First AI Cost Compiler (LLM -> Regex/SLM)',
		endpoint: BATCH10_ENDPOINTS.f47,
		aliasEndpoint: BATCH10_ALIAS_ENDPOINTS.f47,
		description:
			'Deterministic-first AI cost compilation rules promoting LLM steps to regex or SLM paths.',
	},
	{
		key: 'f48',
		code: 'R03-F48',
		label: 'First-Class Typed MCP Server & Client Nodes',
		endpoint: BATCH10_ENDPOINTS.f48,
		aliasEndpoint: BATCH10_ALIAS_ENDPOINTS.f48,
		description:
			'Typed MCP server and client node definitions, schema contracts, and transport bindings.',
	},
	{
		key: 'f49',
		code: 'R03-F49',
		label: 'Tier-1 Certified Connector Matrix & Health Telemetry',
		endpoint: BATCH10_ENDPOINTS.f49,
		aliasEndpoint: BATCH10_ALIAS_ENDPOINTS.f49,
		description:
			'Tier-1 certified connector inventory, compatibility matrix entries, and health telemetry.',
	},
	{
		key: 'f50',
		code: 'R03-F50',
		label: 'Unified CloudEvents 1.0 Portfolio Event Bus (NATS JetStream)',
		endpoint: BATCH10_ENDPOINTS.f50,
		aliasEndpoint: BATCH10_ALIAS_ENDPOINTS.f50,
		description:
			'Unified CloudEvents 1.0 portfolio event streams, NATS JetStream subjects, and retention rules.',
	},
] as const;

export interface Batch10AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch10ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch10AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch10Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch10RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch10ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch10RecordStatus;
}

export interface Batch10ListResponse {
	readonly items: readonly Batch10Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch10CreatePayload {
	readonly name: string;
	readonly status?: Batch10RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch10CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch10UpdatePayload {
	readonly name?: string;
	readonly status?: Batch10RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch10RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch10HealthResponse {
	readonly status: string;
	readonly feature: Batch10FeatureKey;
	readonly timestamp?: string;
	readonly details?: Record<string, unknown>;
}

export interface Batch10ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch10ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch10ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch10ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch10AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch10FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch10ApiError> {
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

	return new Batch10ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch10ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch10Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch10Record[];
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

function normalizeHealthResponse(feature: Batch10FeatureKey, raw: unknown): Batch10HealthResponse {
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

export class ProdBatch10ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch10AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch10ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch10FeatureKey,
		suffixPath?: string,
		query?: Batch10ListOptions,
	): string {
		const endpoint = BATCH10_ENDPOINTS[feature];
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

	async list(
		feature: Batch10FeatureKey,
		options?: Batch10ListOptions,
	): Promise<Batch10ListResponse> {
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

	async get(feature: Batch10FeatureKey, id: string): Promise<Batch10Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch10Record;
	}

	async create(
		feature: Batch10FeatureKey,
		payload: Batch10CreatePayload,
		options?: Batch10CreateOptions,
	): Promise<Batch10Record> {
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

		return (await response.json()) as Batch10Record;
	}

	async update(
		feature: Batch10FeatureKey,
		id: string,
		payload: Batch10UpdatePayload,
	): Promise<Batch10Record> {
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

		return (await response.json()) as Batch10Record;
	}

	async remove(feature: Batch10FeatureKey, id: string): Promise<Batch10RemoveResponse> {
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

	async health(feature: Batch10FeatureKey): Promise<Batch10HealthResponse> {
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
