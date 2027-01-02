type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => {
	if (!v || typeof v !== 'object' || Array.isArray(v))
		throw new Error('Invalid edge cache response.');
	return v as Obj;
};
const ref = (v: string) => /^[A-Za-z0-9_.:-]{1,160}$/.test(v) && v !== '.' && v !== '..';
const id = (v: unknown): v is string =>
	typeof v === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(v);
export type Backend = 'adaptive-lru' | 'hybrid-edge' | 'redis-cluster';
export type PolicyStatus = 'active' | 'bypassed' | 'archived';
export interface EdgePolicy {
	id: string;
	workspaceId: string;
	routeRef: string;
	backend: Backend;
	ttlSeconds: number;
	streamingEnabled: boolean;
	status: PolicyStatus;
	version: number;
}
const route = (v: unknown): v is string => v === 'workflow-overview' || v === 'workflow-node-index';
function policy(v: unknown, w: string): EdgePolicy {
	const p = obj(v);
	if (
		!id(p.id) ||
		p.workspaceId !== w ||
		!route(p.routeRef) ||
		!['adaptive-lru', 'hybrid-edge', 'redis-cluster'].includes(String(p.backend)) ||
		!Number.isInteger(p.ttlSeconds) ||
		Number(p.ttlSeconds) < 5 ||
		Number(p.ttlSeconds) > 300 ||
		typeof p.streamingEnabled !== 'boolean' ||
		!['active', 'bypassed', 'archived'].includes(String(p.status)) ||
		!Number.isSafeInteger(p.version) ||
		Number(p.version) < 1
	)
		throw new Error('Invalid edge policy.');
	return {
		id: p.id,
		workspaceId: w,
		routeRef: p.routeRef,
		backend: p.backend as Backend,
		ttlSeconds: Number(p.ttlSeconds),
		streamingEnabled: p.streamingEnabled,
		status: p.status as PolicyStatus,
		version: Number(p.version),
	};
}
export interface EdgeResult {
	source: 'local' | 'redis' | 'origin' | 'coalesced';
	remoteDegraded: boolean;
	value: unknown;
}
export interface EdgeBenchmark {
	baselineP95: number;
	optimizedP95: number;
	reduction: number;
	slaTargetMet: boolean;
	sampleCount: number;
	measurementKind: 'authorized_fixture';
}
/** Strict bounded SSE framing. A closed connection without a valid done count
 * is not a successful stream. */
export async function readEdgeSse(
	response: Response,
	signal: AbortSignal,
	onData: (data: unknown) => void,
) {
	if (
		!response.ok ||
		!response.body ||
		!response.headers.get('content-type')?.includes('text/event-stream')
	)
		throw new Error('Edge stream unavailable.');
	const reader = response.body.getReader(),
		decoder = new TextDecoder('utf-8', { fatal: true });
	let buffer = '',
		size = 0,
		count = 0,
		done = false;
	try {
		while (true) {
			if (signal.aborted) throw new Error('Edge stream cancelled.');
			const chunk = await reader.read();
			if (chunk.done) break;
			size += chunk.value.byteLength;
			if (size > 1049600) throw new Error('Edge stream size limit exceeded.');
			buffer += decoder.decode(chunk.value, { stream: true });
			let end: number;
			while ((end = buffer.indexOf('\n\n')) >= 0) {
				const frame = buffer.slice(0, end);
				buffer = buffer.slice(end + 2);
				const lines = frame.split('\n');
				if (
					done ||
					lines.length !== 2 ||
					!lines[0].startsWith('event: ') ||
					!lines[1].startsWith('data: ')
				)
					throw new Error('Invalid edge stream frame.');
				const event = lines[0].slice(7),
					data: unknown = JSON.parse(lines[1].slice(6));
				if (event === 'data') {
					if (++count > 128) throw new Error('Edge stream frame limit exceeded.');
					onData(data);
				} else if (event === 'done') {
					if (obj(data).chunks !== count) throw new Error('Invalid edge stream completion.');
					done = true;
				} else throw new Error('Unexpected edge stream event.');
			}
		}
		buffer += decoder.decode();
		if (!done || buffer.length !== 0)
			throw new Error('Edge stream ended before verified completion.');
		return count;
	} finally {
		try {
			await reader.cancel();
		} catch {}
		reader.releaseLock();
	}
}
export class NativeEdgeClient {
	constructor(
		private readonly transport: typeof fetch = async (input, init) => await fetch(input, init),
	) {}
	private path(project: string, p?: string) {
		if (!ref(project) || (p !== undefined && !id(p)))
			throw new Error('Invalid edge project or policy ID.');
		return (
			'/api/v2/nrj8n/edge-caching-streaming-latency-optimization/' +
			encodeURIComponent(project) +
			(p ? '/' + p : '')
		);
	}
	private async request(
		path: string,
		method: 'GET' | 'POST' | 'PATCH',
		payload: unknown,
		key: string | undefined,
		signal: AbortSignal,
	) {
		const response = await this.transport(path, {
			method,
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			headers: {
				accept: 'application/json',
				...(method === 'GET' ? {} : { 'content-type': 'application/json' }),
				...(key ? { 'idempotency-key': key } : {}),
			},
			...(method === 'GET' ? {} : { body: JSON.stringify(payload) }),
			signal,
		});
		if (!response.ok) throw new Error('Edge request failed (HTTP ' + response.status + ').');
		const text = await response.text();
		if (text.length > 1048576) throw new Error('Edge response size limit exceeded.');
		const data = obj(obj(JSON.parse(text)).data);
		if (data.schemaVersion !== 1) throw new Error('Invalid edge response version.');
		return data;
	}
	async list(project: string, signal: AbortSignal) {
		const d = await this.request(this.path(project), 'GET', undefined, undefined, signal);
		if (
			!Array.isArray(d.items) ||
			!Array.isArray(d.routes) ||
			d.items.length > 100 ||
			d.routes.some((r) => !route(r))
		)
			throw new Error('Invalid edge policy list.');
		return { routes: d.routes as string[], items: d.items.map((v) => policy(v, project)) };
	}
	async create(
		project: string,
		routeRef: string,
		backend: Backend,
		ttlSeconds: number,
		streamingEnabled: boolean,
		key: string,
		signal: AbortSignal,
	) {
		if (!route(routeRef) || !Number.isInteger(ttlSeconds) || ttlSeconds < 5 || ttlSeconds > 300)
			throw new Error('Invalid edge policy.');
		const d = await this.request(
			this.path(project),
			'POST',
			{
				schemaVersion: 1,
				policy: {
					workspaceId: project,
					routeRef,
					cacheBackend: backend,
					ttlSeconds,
					streamingEnabled,
				},
			},
			key,
			signal,
		);
		if (!id(d.id) || d.status !== 'active' || d.version !== 1)
			throw new Error('Invalid edge create receipt.');
		return d.id;
	}
	async change(
		project: string,
		p: EdgePolicy,
		status: PolicyStatus,
		ttlSeconds: number,
		key: string,
		signal: AbortSignal,
	) {
		const d = await this.request(
			this.path(project, p.id),
			'PATCH',
			{ schemaVersion: 1, policy: { version: p.version, status, ttlSeconds } },
			key,
			signal,
		);
		if (d.id !== p.id || d.status !== status || d.version !== p.version + 1)
			throw new Error('Invalid edge policy receipt.');
		return d;
	}
	async execute(
		project: string,
		p: string,
		requestRef: string,
		signal: AbortSignal,
	): Promise<EdgeResult> {
		if (!ref(requestRef)) throw new Error('Invalid native workflow ID.');
		const d = await this.request(
			this.path(project, p) + '/execute',
			'POST',
			{ schemaVersion: 1, requestRef },
			undefined,
			signal,
		);
		if (
			!['local', 'redis', 'origin', 'coalesced'].includes(String(d.source)) ||
			typeof d.remoteDegraded !== 'boolean' ||
			!Object.hasOwn(d, 'value')
		)
			throw new Error('Invalid cache result.');
		return {
			source: d.source as EdgeResult['source'],
			remoteDegraded: d.remoteDegraded,
			value: d.value,
		};
	}
	async benchmark(
		project: string,
		p: string,
		requestRef: string,
		samples: number,
		key: string,
		signal: AbortSignal,
	): Promise<EdgeBenchmark> {
		if (!ref(requestRef) || !Number.isInteger(samples) || samples < 20 || samples > 100)
			throw new Error('Invalid benchmark fixture.');
		const d = await this.request(
			this.path(project, p) + '/benchmark',
			'POST',
			{ schemaVersion: 1, requestRef, samples },
			key,
			signal,
		);
		if (
			d.measurementKind !== 'authorized_fixture' ||
			d.sampleCount !== samples ||
			typeof d.baselineP95 !== 'number' ||
			d.baselineP95 <= 0 ||
			typeof d.optimizedP95 !== 'number' ||
			d.optimizedP95 <= 0 ||
			typeof d.reduction !== 'number' ||
			!Number.isFinite(d.reduction) ||
			d.slaTargetMet !== d.reduction >= 40
		)
			throw new Error('Invalid benchmark evidence.');
		return {
			baselineP95: d.baselineP95,
			optimizedP95: d.optimizedP95,
			reduction: d.reduction,
			slaTargetMet: d.slaTargetMet === true,
			sampleCount: samples,
			measurementKind: 'authorized_fixture',
		};
	}
	async stream(
		project: string,
		p: string,
		requestRef: string,
		signal: AbortSignal,
		onData: (data: unknown) => void,
	) {
		if (!ref(requestRef)) throw new Error('Invalid native workflow ID.');
		const response = await this.transport(
			this.path(project, p) + '/stream?requestRef=' + encodeURIComponent(requestRef),
			{
				method: 'GET',
				credentials: 'same-origin',
				cache: 'no-store',
				redirect: 'error',
				headers: { accept: 'text/event-stream' },
				signal,
			},
		);
		return await readEdgeSse(response, signal, onData);
	}
}
