export type Batch1FeatureSlug = 'r03-f01' | 'r03-f02' | 'r03-f03' | 'r03-f04' | 'r03-f05';

export interface Batch1FeatureDefinition {
	readonly slug: Batch1FeatureSlug;
	readonly code: string;
	readonly title: string;
	readonly endpoint: string;
	readonly description: string;
}

export const BATCH1_FEATURE_ENDPOINTS: Readonly<Record<Batch1FeatureSlug, string>> = {
	'r03-f01': '/api/v2/nrj8n/durable-dag-workflow-runtime',
	'r03-f02': '/api/v2/nrj8n/cloudevents-cross-platform-bus',
	'r03-f03': '/api/v2/nrj8n/human-in-the-loop-approval-nodes',
	'r03-f04': '/api/v2/nrj8n/langchain-mcp-agent-orchestration',
	'r03-f05': '/api/v2/nrj8n/gitops-workflow-versioning',
};

export const BATCH1_FEATURES: readonly Batch1FeatureDefinition[] = [
	{
		slug: 'r03-f01',
		code: 'R03-F01',
		title: 'Durable DAG Workflow Runtime',
		endpoint: BATCH1_FEATURE_ENDPOINTS['r03-f01'],
		description: 'Durable DAG execution graphs, checkpoints, and deterministic recovery policies.',
	},
	{
		slug: 'r03-f02',
		code: 'R03-F02',
		title: 'CloudEvents Cross-Platform Bus',
		endpoint: BATCH1_FEATURE_ENDPOINTS['r03-f02'],
		description: 'CloudEvents topics, cross-platform subscriptions, and delivery contracts.',
	},
	{
		slug: 'r03-f03',
		code: 'R03-F03',
		title: 'Human-in-the-Loop Approval Nodes',
		endpoint: BATCH1_FEATURE_ENDPOINTS['r03-f03'],
		description: 'Approval gates, reviewer routing, and SLA escalation controls.',
	},
	{
		slug: 'r03-f04',
		code: 'R03-F04',
		title: 'LangChain / MCP Agent Orchestration',
		endpoint: BATCH1_FEATURE_ENDPOINTS['r03-f04'],
		description: 'MCP tool servers, agent orchestration graphs, and execution guardrails.',
	},
	{
		slug: 'r03-f05',
		code: 'R03-F05',
		title: 'GitOps Workflow Versioning',
		endpoint: BATCH1_FEATURE_ENDPOINTS['r03-f05'],
		description: 'Declarative GitOps workflow releases, branch syncs, and atomic rollbacks.',
	},
];

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
	[key: string]: JsonValue | undefined;
}
export type JsonArray = JsonValue[];

export interface ControlPlaneRecord {
	readonly id: string;
	readonly name?: string;
	readonly status?: string;
	readonly version: number;
	readonly payload?: JsonObject;
	readonly createdAt?: string;
	readonly updatedAt?: string;
	readonly [key: string]: unknown;
}

export interface CreateRecordInput {
	readonly name?: string;
	readonly status?: string;
	readonly payload?: JsonObject;
	readonly [key: string]: unknown;
}

export interface UpdateRecordInput {
	readonly version: number;
	readonly name?: string;
	readonly status?: string;
	readonly payload?: JsonObject;
	readonly [key: string]: unknown;
}

export interface DeleteRecordResult {
	readonly id: string;
	readonly deleted: boolean;
}

export interface NormalizedApiResponse<T> {
	readonly ok: boolean;
	readonly status: number;
	readonly data?: T;
	readonly errorCode?: string;
	readonly errorMessage?: string;
	readonly degradedFallbackUsed?: boolean;
}

export type AuthMode = 'apiKey' | 'bearer';

export interface ProdBatch1AuthConfig {
	readonly bearerToken?: string;
	readonly apiKey?: string;
}

export type FetchFn = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface ProdBatch1ClientOptions {
	readonly baseUrl?: string;
	readonly auth?: ProdBatch1AuthConfig;
	readonly fetchFn?: FetchFn;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readStringField(
	obj: Record<string, unknown>,
	keys: readonly string[],
): string | undefined {
	for (const key of keys) {
		const value = obj[key];
		if (typeof value === 'string' && value.length > 0) {
			return value;
		}
	}
	return undefined;
}

function extractDegradedFallbackFlag(response: Response, parsedBody: unknown): boolean {
	if (response.headers.get('x-degraded-fallback') === 'true') {
		return true;
	}
	if (!isPlainRecord(parsedBody)) {
		return false;
	}
	if (parsedBody.degradedFallbackUsed === true) {
		return true;
	}
	if (isPlainRecord(parsedBody.meta) && parsedBody.meta.degradedFallbackUsed === true) {
		return true;
	}
	return false;
}

function extractErrorDetails(
	response: Response,
	parsedBody: unknown,
): { readonly errorCode: string; readonly errorMessage: string } {
	const fallbackCode = `HTTP_${response.status}`;
	const fallbackMessage = response.statusText || `Request failed with status ${response.status}`;

	if (!isPlainRecord(parsedBody)) {
		return { errorCode: fallbackCode, errorMessage: fallbackMessage };
	}

	const nestedError = isPlainRecord(parsedBody.error) ? parsedBody.error : undefined;
	const errorCode =
		readStringField(parsedBody, ['errorCode', 'code']) ??
		(nestedError ? readStringField(nestedError, ['errorCode', 'code']) : undefined) ??
		fallbackCode;

	const errorMessage =
		readStringField(parsedBody, ['errorMessage', 'message']) ??
		(nestedError ? readStringField(nestedError, ['errorMessage', 'message']) : undefined) ??
		(typeof parsedBody.error === 'string' && parsedBody.error.length > 0
			? parsedBody.error
			: undefined) ??
		fallbackMessage;

	return { errorCode, errorMessage };
}

async function parseJsonSafely(response: Response): Promise<unknown> {
	const text = await response.text();
	if (text.trim().length === 0) {
		return undefined;
	}
	try {
		return JSON.parse(text) as unknown;
	} catch {
		return { message: text };
	}
}

export class ProdBatch1Client {
	private readonly baseUrl: string;
	private readonly fetchFn: FetchFn;
	private auth: ProdBatch1AuthConfig;

	constructor(options: ProdBatch1ClientOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.auth = options.auth ?? {};
		this.fetchFn = options.fetchFn ?? (async (input, init) => await globalThis.fetch(input, init));
	}

	setAuth(auth: ProdBatch1AuthConfig): void {
		this.auth = {
			bearerToken: auth.bearerToken?.trim() || undefined,
			apiKey: auth.apiKey?.trim() || undefined,
		};
	}

	getEndpoint(featureSlug: Batch1FeatureSlug): string {
		return `${this.baseUrl}${BATCH1_FEATURE_ENDPOINTS[featureSlug]}`;
	}

	getSseStreamUrl(featureSlug: Batch1FeatureSlug, id: string): string {
		return `${this.getEndpoint(featureSlug)}/${encodeURIComponent(id)}/stream`;
	}

	private buildHeaders(extraHeaders?: Readonly<Record<string, string>>): Record<string, string> {
		const headers: Record<string, string> = {
			Accept: 'application/json',
		};

		const bearerToken = this.auth.bearerToken?.trim();
		const apiKey = this.auth.apiKey?.trim();

		if (bearerToken) {
			headers.Authorization = `Bearer ${bearerToken}`;
		} else if (apiKey) {
			headers['X-N8N-API-KEY'] = apiKey;
		}

		if (extraHeaders) {
			for (const [key, value] of Object.entries(extraHeaders)) {
				headers[key] = value;
			}
		}

		return headers;
	}

	private async executeRequest<T>(
		url: string,
		init: RequestInit,
		unwrapData: (parsedBody: unknown) => T,
	): Promise<NormalizedApiResponse<T>> {
		try {
			const response = await this.fetchFn(url, init);
			const parsedBody = await parseJsonSafely(response);
			const degradedFallbackUsed = extractDegradedFallbackFlag(response, parsedBody);

			if (!response.ok) {
				const { errorCode, errorMessage } = extractErrorDetails(response, parsedBody);
				return {
					ok: false,
					status: response.status,
					errorCode,
					errorMessage,
					...(degradedFallbackUsed ? { degradedFallbackUsed: true } : {}),
				};
			}

			return {
				ok: true,
				status: response.status,
				data: unwrapData(parsedBody),
				...(degradedFallbackUsed ? { degradedFallbackUsed: true } : {}),
			};
		} catch (error: unknown) {
			return {
				ok: false,
				status: 0,
				errorCode: 'NETWORK_ERROR',
				errorMessage: error instanceof Error ? error.message : 'Network request failed',
			};
		}
	}

	async listRecords(
		featureSlug: Batch1FeatureSlug,
	): Promise<NormalizedApiResponse<ControlPlaneRecord[]>> {
		return await this.executeRequest<ControlPlaneRecord[]>(
			this.getEndpoint(featureSlug),
			{
				method: 'GET',
				headers: this.buildHeaders(),
			},
			(parsedBody) => {
				if (Array.isArray(parsedBody)) {
					return parsedBody as ControlPlaneRecord[];
				}
				if (isPlainRecord(parsedBody)) {
					if (Array.isArray(parsedBody.data)) {
						return parsedBody.data as ControlPlaneRecord[];
					}
					if (Array.isArray(parsedBody.items)) {
						return parsedBody.items as ControlPlaneRecord[];
					}
					if (Array.isArray(parsedBody.records)) {
						return parsedBody.records as ControlPlaneRecord[];
					}
				}
				return [];
			},
		);
	}

	async createRecord(
		featureSlug: Batch1FeatureSlug,
		idempotencyKey: string,
		body: CreateRecordInput,
	): Promise<NormalizedApiResponse<ControlPlaneRecord>> {
		return await this.executeRequest<ControlPlaneRecord>(
			this.getEndpoint(featureSlug),
			{
				method: 'POST',
				headers: this.buildHeaders({
					'Content-Type': 'application/json',
					'Idempotency-Key': idempotencyKey,
				}),
				body: JSON.stringify(body),
			},
			(parsedBody) => {
				if (isPlainRecord(parsedBody) && isPlainRecord(parsedBody.data)) {
					return parsedBody.data as ControlPlaneRecord;
				}
				return parsedBody as ControlPlaneRecord;
			},
		);
	}

	async updateRecord(
		featureSlug: Batch1FeatureSlug,
		id: string,
		body: UpdateRecordInput,
	): Promise<NormalizedApiResponse<ControlPlaneRecord>> {
		return await this.executeRequest<ControlPlaneRecord>(
			`${this.getEndpoint(featureSlug)}/${encodeURIComponent(id)}`,
			{
				method: 'PATCH',
				headers: this.buildHeaders({
					'Content-Type': 'application/json',
				}),
				body: JSON.stringify(body),
			},
			(parsedBody) => {
				if (isPlainRecord(parsedBody) && isPlainRecord(parsedBody.data)) {
					return parsedBody.data as ControlPlaneRecord;
				}
				return parsedBody as ControlPlaneRecord;
			},
		);
	}

	async deleteRecord(
		featureSlug: Batch1FeatureSlug,
		id: string,
	): Promise<NormalizedApiResponse<DeleteRecordResult>> {
		return await this.executeRequest<DeleteRecordResult>(
			`${this.getEndpoint(featureSlug)}/${encodeURIComponent(id)}`,
			{
				method: 'DELETE',
				headers: this.buildHeaders(),
			},
			(parsedBody) => {
				if (isPlainRecord(parsedBody) && isPlainRecord(parsedBody.data)) {
					const data = parsedBody.data;
					return {
						id: typeof data.id === 'string' ? data.id : id,
						deleted: typeof data.deleted === 'boolean' ? data.deleted : true,
					};
				}
				if (isPlainRecord(parsedBody)) {
					return {
						id: typeof parsedBody.id === 'string' ? parsedBody.id : id,
						deleted: typeof parsedBody.deleted === 'boolean' ? parsedBody.deleted : true,
					};
				}
				return { id, deleted: true };
			},
		);
	}
}
