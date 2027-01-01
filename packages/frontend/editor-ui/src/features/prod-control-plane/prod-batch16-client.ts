export type Batch16FeatureKey = 'f76' | 'f77' | 'f78' | 'f79' | 'f80';

export interface Batch16FeatureMeta {
	key: Batch16FeatureKey;
	id: string;
	title: string;
	endpoint: string;
	aliasEndpoint: string;
}

export const BATCH16_FEATURES: readonly Batch16FeatureMeta[] = [
	{
		key: 'f76',
		id: 'R03-F76',
		title: 'Cross-Workspace Federated Workflow Mesh',
		endpoint: '/api/v2/nrj8n/f76-federated-mesh',
		aliasEndpoint: '/api/v2/nrj8n/cross-workspace-federated-workflow-mesh',
	},
	{
		key: 'f77',
		id: 'R03-F77',
		title: 'Live Canvas Collaborative Editing & Review Comments',
		endpoint: '/api/v2/nrj8n/f77-live-canvas-crdt',
		aliasEndpoint: '/api/v2/nrj8n/live-canvas-collaborative-editing-review-comments',
	},
	{
		key: 'f78',
		id: 'R03-F78',
		title: 'Autonomous Self-Optimizing Workflow Topology Advisor',
		endpoint: '/api/v2/nrj8n/f78-topology-advisor',
		aliasEndpoint: '/api/v2/nrj8n/autonomous-self-optimizing-workflow-topology-advisor',
	},
	{
		key: 'f79',
		id: 'R03-F79',
		title: 'Open-Weight AI Model & GPU/Fine-Tuning Strategy',
		endpoint: '/api/v2/nrj8n/f79-open-weight-ai',
		aliasEndpoint: '/api/v2/nrj8n/open-weight-ai-model-research-gpu-finetuning-strategy',
	},
	{
		key: 'f80',
		id: 'R03-F80',
		title: 'Autonomous Natural-Language AI Execution',
		endpoint: '/api/v2/nrj8n/f80-autonomous-nl-execution',
		aliasEndpoint: '/api/v2/nrj8n/autonomous-natural-language-ai-execution',
	},
];

export const BATCH16_ENDPOINTS: Record<Batch16FeatureKey, string> = {
	f76: '/api/v2/nrj8n/f76-federated-mesh',
	f77: '/api/v2/nrj8n/f77-live-canvas-crdt',
	f78: '/api/v2/nrj8n/f78-topology-advisor',
	f79: '/api/v2/nrj8n/f79-open-weight-ai',
	f80: '/api/v2/nrj8n/f80-autonomous-nl-execution',
};

export const BATCH16_SSE_FEATURE: Batch16FeatureKey = 'f80';
export const BATCH16_SSE_ENDPOINT = '/api/v2/nrj8n/f80-autonomous-nl-execution/stream';

export interface Batch16Record {
	id: string;
	version: number;
	status: string;
	payload: Record<string, unknown>;
	createdAt: string;
	updatedAt: string;
}

export class Batch16ApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'Batch16ApiError';
	}
}

export function buildBatch16AuthHeaders(
	credentials: { apiKey?: string; bearerToken?: string },
	idempotencyKey?: string,
): Record<string, string> {
	const headers: Record<string, string> = {
		'Content-Type': 'application/json',
	};
	if (credentials.bearerToken) {
		headers.Authorization = `Bearer ${credentials.bearerToken}`;
	} else if (credentials.apiKey) {
		headers['x-api-key'] = credentials.apiKey;
	}
	if (idempotencyKey) {
		headers['Idempotency-Key'] = idempotencyKey;
	}
	return headers;
}

export class ProdBatch16ControlPlaneClient {
	constructor(
		private readonly baseUrl: string,
		private readonly credentials: { apiKey?: string; bearerToken?: string },
		private readonly fetchImpl: typeof fetch = fetch,
	) {}

	private async request<T>(path: string, init: RequestInit, idempotencyKey?: string): Promise<T> {
		const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
			...init,
			headers: {
				...buildBatch16AuthHeaders(this.credentials, idempotencyKey),
				...(init.headers as Record<string, string> | undefined),
			},
		});
		if (!res.ok) {
			const text = await res.text();
			throw new Batch16ApiError(res.status, `HTTP_${res.status}`, text || res.statusText);
		}
		return (await res.json()) as T;
	}

	async list(feature: Batch16FeatureKey): Promise<Batch16Record[]> {
		const data = await this.request<{ items: Batch16Record[] }>(BATCH16_ENDPOINTS[feature], {
			method: 'GET',
		});
		return data.items;
	}

	async create(
		feature: Batch16FeatureKey,
		body: Record<string, unknown>,
		idempotencyKey?: string,
	): Promise<{ record: Batch16Record; deduplicated: boolean }> {
		return await this.request(
			BATCH16_ENDPOINTS[feature],
			{ method: 'POST', body: JSON.stringify(body) },
			idempotencyKey,
		);
	}

	async update(
		feature: Batch16FeatureKey,
		id: string,
		body: Record<string, unknown>,
	): Promise<{ record: Batch16Record }> {
		return await this.request(`${BATCH16_ENDPOINTS[feature]}/${encodeURIComponent(id)}`, {
			method: 'PATCH',
			body: JSON.stringify(body),
		});
	}

	async remove(feature: Batch16FeatureKey, id: string): Promise<{ deleted: boolean }> {
		return await this.request(`${BATCH16_ENDPOINTS[feature]}/${encodeURIComponent(id)}`, {
			method: 'DELETE',
		});
	}
}
