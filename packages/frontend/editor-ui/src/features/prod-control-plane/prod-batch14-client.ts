export type Batch14FeatureKey = 'f66' | 'f67' | 'f68' | 'f69' | 'f70';

export type Batch14RecordStatus = 'active' | 'draft' | 'paused' | 'archived';

export type Batch14SseStatus = 'disconnected' | 'connecting' | 'connected' | 'error';

export interface Batch14FeatureDefinition {
	readonly key: Batch14FeatureKey;
	readonly code: string;
	readonly label: string;
	readonly endpoint: string;
	readonly supportsSse: boolean;
	readonly description: string;
}

export const BATCH14_ENDPOINTS: Readonly<Record<Batch14FeatureKey, string>> = {
	f66: '/api/v2/nrj8n/sub-workflow-package-registry-semantic-versioning',
	f67: '/api/v2/nrj8n/deterministic-cron-timezone-holiday-aware-scheduler',
	f68: '/api/v2/nrj8n/air-gapped-enterprise-kubernetes-operator-vault-sync',
	f69: '/api/v2/nrj8n/visual-multi-agent-supervisor-consensus-router-node',
	f70: '/api/v2/nrj8n/soc2-iso27001-tamper-evident-execution-audit-export',
};

export const BATCH14_SSE_FEATURE: Batch14FeatureKey = 'f70';

export const BATCH14_SSE_ENDPOINT = `${BATCH14_ENDPOINTS.f70}/stream`;

export const BATCH14_FEATURES: readonly Batch14FeatureDefinition[] = [
	{
		key: 'f66',
		code: 'R03-F66',
		label: 'Sub-Workflow Package Registry',
		endpoint: BATCH14_ENDPOINTS.f66,
		supportsSse: false,
		description:
			'Sub-workflow package registry with semantic versioning, compatibility ranges, and publish controls.',
	},
	{
		key: 'f67',
		code: 'R03-F67',
		label: 'Deterministic Holiday Scheduler',
		endpoint: BATCH14_ENDPOINTS.f67,
		supportsSse: false,
		description:
			'Deterministic cron schedules with timezone awareness, regional holiday calendars, and blackout windows.',
	},
	{
		key: 'f68',
		code: 'R03-F68',
		label: 'Air-Gapped K8s Operator',
		endpoint: BATCH14_ENDPOINTS.f68,
		supportsSse: false,
		description:
			'Air-gapped enterprise Kubernetes operator reconciliation policies and offline Vault secret sync.',
	},
	{
		key: 'f69',
		code: 'R03-F69',
		label: 'Multi-Agent Consensus Router',
		endpoint: BATCH14_ENDPOINTS.f69,
		supportsSse: false,
		description:
			'Visual multi-agent supervisor consensus router node configurations, quorum rules, and escalation policies.',
	},
	{
		key: 'f70',
		code: 'R03-F70',
		label: 'Tamper-Evident Audit Export',
		endpoint: BATCH14_ENDPOINTS.f70,
		supportsSse: true,
		description:
			'SOC2 and ISO27001 tamper-evident execution audit exports with live SSE event streaming.',
	},
] as const;

export interface Batch14AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export interface Batch14ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: Batch14AuthConfig;
	readonly fetchImpl?: typeof fetch;
}

export interface Batch14Record {
	readonly id: string;
	readonly name: string;
	readonly status: Batch14RecordStatus;
	readonly version: number;
	readonly config: Record<string, unknown>;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export interface Batch14ListOptions {
	readonly limit?: number;
	readonly cursor?: string;
	readonly status?: Batch14RecordStatus;
}

export interface Batch14ListResponse {
	readonly items: readonly Batch14Record[];
	readonly total: number;
	readonly nextCursor?: string | null;
}

export interface Batch14CreatePayload {
	readonly name: string;
	readonly status?: Batch14RecordStatus;
	readonly config?: Record<string, unknown>;
}

export interface Batch14CreateOptions {
	readonly idempotencyKey?: string;
}

export interface Batch14UpdatePayload {
	readonly name?: string;
	readonly status?: Batch14RecordStatus;
	readonly config?: Record<string, unknown>;
	readonly version: number;
}

export interface Batch14RemoveResponse {
	readonly id: string;
	readonly deleted: boolean;
}

export interface Batch14ApiErrorDetails {
	readonly status: number;
	readonly code: string;
	readonly message: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;
}

export class Batch14ApiError extends Error {
	readonly status: number;
	readonly code: string;
	readonly retryAfterSeconds?: number;
	readonly details?: Record<string, unknown>;

	constructor(errorDetails: Batch14ApiErrorDetails) {
		super(errorDetails.message);
		this.name = 'Batch14ApiError';
		this.status = errorDetails.status;
		this.code = errorDetails.code;
		this.retryAfterSeconds = errorDetails.retryAfterSeconds;
		this.details = errorDetails.details;
	}
}

export function buildAuthHeaders(auth?: Batch14AuthConfig): Record<string, string> {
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

function createIdempotencyKey(feature: Batch14FeatureKey): string {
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

async function parseErrorResponse(response: Response): Promise<Batch14ApiError> {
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

	return new Batch14ApiError({
		status,
		code,
		message,
		retryAfterSeconds,
		details,
	});
}

function normalizeListResponse(raw: unknown): Batch14ListResponse {
	if (Array.isArray(raw)) {
		return {
			items: raw as readonly Batch14Record[],
			total: raw.length,
			nextCursor: null,
		};
	}

	if (isRecord(raw) && Array.isArray(raw.items)) {
		const items = raw.items as readonly Batch14Record[];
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

export class ProdBatch14ControlPlaneClient {
	private readonly baseUrl: string;
	private readonly auth?: Batch14AuthConfig;
	private readonly fetchImpl: typeof fetch;

	constructor(options: Batch14ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth;
		this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
	}

	private buildUrl(
		feature: Batch14FeatureKey,
		suffixPath?: string,
		query?: Batch14ListOptions,
	): string {
		const endpoint = BATCH14_ENDPOINTS[feature];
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

	getStreamUrl(feature: Batch14FeatureKey = BATCH14_SSE_FEATURE): string {
		if (feature !== BATCH14_SSE_FEATURE) {
			throw new Error(`SSE stream is only supported for ${BATCH14_SSE_FEATURE} (R03-F70).`);
		}
		return `${this.baseUrl}${BATCH14_SSE_ENDPOINT}`;
	}

	async list(
		feature: Batch14FeatureKey,
		options?: Batch14ListOptions,
	): Promise<Batch14ListResponse> {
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

	async get(feature: Batch14FeatureKey, id: string): Promise<Batch14Record> {
		const url = this.buildUrl(feature, encodeURIComponent(id));
		const headers = buildAuthHeaders(this.auth);

		const response = await this.fetchImpl(url, {
			method: 'GET',
			headers,
		});

		if (!response.ok) {
			throw await parseErrorResponse(response);
		}

		return (await response.json()) as Batch14Record;
	}

	async create(
		feature: Batch14FeatureKey,
		payload: Batch14CreatePayload,
		options?: Batch14CreateOptions,
	): Promise<Batch14Record> {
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

		return (await response.json()) as Batch14Record;
	}

	async update(
		feature: Batch14FeatureKey,
		id: string,
		payload: Batch14UpdatePayload,
	): Promise<Batch14Record> {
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

		return (await response.json()) as Batch14Record;
	}

	async remove(feature: Batch14FeatureKey, id: string): Promise<Batch14RemoveResponse> {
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
