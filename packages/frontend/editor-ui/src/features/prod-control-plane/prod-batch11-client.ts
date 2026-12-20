export type Batch11FeatureKey = 'f51' | 'f52' | 'f53' | 'f54' | 'f55';

export type Batch11RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export type Batch11SseStatus = 'disconnected' | 'connecting' | 'connected' | 'error';

export interface Batch11FeatureDefinition {
	readonly key: Batch11FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly supportsSse: boolean;
	readonly description: string;
}

export const BATCH11_ENDPOINTS: Readonly<Record<Batch11FeatureKey, string>> = {
	f51: '/api/v2/nrj8n/long-running-agent-checkpoint-handoff',
	f52: '/api/v2/nrj8n/native-cdc-streaming-search-graphrag-ingestor',
	f53: '/api/v2/nrj8n/gitops-workflow-as-code-branch-previews-pr-diff',
	f54: '/api/v2/nrj8n/multi-channel-interactive-hitl-approval-cards',
	f55: '/api/v2/nrj8n/embedded-white-label-ipaas-sdk',
};

export const BATCH11_SSE_FEATURE: Batch11FeatureKey = 'f55';

export const BATCH11_SSE_ENDPOINT = `${BATCH11_ENDPOINTS.f55}/stream`;

export const BATCH11_FEATURES: readonly Batch11FeatureDefinition[] = [
	{
		key: 'f51',
		code: 'R03-F51',
		label: 'Agent Checkpoint Handoff',
		endpoint: BATCH11_ENDPOINTS.f51,
		supportsSse: false,
		description:
			'Long-running agent checkpoint persistence, resume tokens, and cross-worker handoff policies.',
	},
	{
		key: 'f52',
		code: 'R03-F52',
		label: 'Native CDC & GraphRAG Ingestor',
		endpoint: BATCH11_ENDPOINTS.f52,
		supportsSse: false,
		description:
			'Native CDC streaming pipelines, incremental search indexing, and GraphRAG ingestion jobs.',
	},
	{
		key: 'f53',
		code: 'R03-F53',
		label: 'GitOps Workflow-as-Code & PR Diff',
		endpoint: BATCH11_ENDPOINTS.f53,
		supportsSse: false,
		description:
			'Workflow-as-code repository bindings, ephemeral branch previews, and pull request diffs.',
	},
	{
		key: 'f54',
		code: 'R03-F54',
		label: 'Multi-Channel HITL Approval Cards',
		endpoint: BATCH11_ENDPOINTS.f54,
		supportsSse: false,
		description:
			'Multi-channel interactive human-in-the-loop approval cards, escalation rules, and SLA timers.',
	},
	{
		key: 'f55',
		code: 'R03-F55',
		label: 'Embedded White-Label iPaaS SDK',
		endpoint: BATCH11_ENDPOINTS.f55,
		supportsSse: true,
		description:
			'Embedded white-label iPaaS SDK configurations, tenant themes, and live SSE event streaming.',
	},
] as const;

export interface Batch11AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch11ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch11AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch11Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch11RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch11ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch11RecordStatus;
}

export interface Batch11ListResponse {
	readonly items: readonly Batch11Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch11CreatePayload {
	readonly name: string;
	readonly status?: Batch11RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch11CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch11UpdatePayload {
	readonly name?: string;
	readonly status?: Batch11RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch11RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch11ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch11ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch11ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch11ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch11AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch11FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch11ApiError> {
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

	return new Batch11ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch11ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch11Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch11Record[];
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

export class ProdBatch11ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch11AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch11ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch11FeatureKey,
		suffixPath?: string,
		query?: Batch11ListOptions,
	): string {
		const endpoint = BATCH11_ENDPOINTS[feature];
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

	getStreamUrl(feature: Batch11FeatureKey = BATCH11_SSE_FEATURE): string {
		if (feature !== BATCH11_SSE_FEATURE) {
			throw new Error(`SSE stream is only supported for ${BATCH11_SSE_FEATURE} (R03-F55).`);
		}
		return `${this.baseUrl}${BATCH11_SSE_ENDPOINT}`;
	}

	async list(
		feature: Batch11FeatureKey,
		options?: Batch11ListOptions,
	): Promise<Batch11ListResponse> {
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

	async get(feature: Batch11FeatureKey, id: string): Promise<Batch11Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch11Record;
	}

	async create(
		feature: Batch11FeatureKey,
		payload: Batch11CreatePayload,
		options?: Batch11CreateOptions,
	): Promise<Batch11Record> {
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

		return (await response.json()) as Batch11Record;
	}

	async update(
		feature: Batch11FeatureKey,
		id: string,
		payload: Batch11UpdatePayload,
	): Promise<Batch11Record> {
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

		return (await response.json()) as Batch11Record;
	}

	async remove(feature: Batch11FeatureKey, id: string): Promise<Batch11RemoveResponse> {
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
