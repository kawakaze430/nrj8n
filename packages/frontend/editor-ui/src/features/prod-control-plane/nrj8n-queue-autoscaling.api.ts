type DecisionReason =
	| 'scale_up'
	| 'scale_down'
	| 'steady'
	| 'capacity_conflict'
	| 'stale_telemetry'
	| 'cooldown';
export type QueuePolicyInput = {
	queueName: string;
	minWorkers: number;
	maxWorkers: number;
	targetJobsPerWorker: number;
};
export type QueuePolicy = {
	id: string;
	queueName: string;
	version: number;
	status: 'active' | 'paused' | 'degraded';
	policy: QueuePolicyInput & {
		lastScaleAtMs: number | null;
		lastDecision: {
			desiredWorkers: number | null;
			reason: DecisionReason;
			memoryPressure: boolean | null;
		} | null;
	};
	intent: {
		id: string;
		status: 'queued' | 'applied' | 'superseded';
		expectedWorkers: number;
		desiredWorkers: number;
	} | null;
};
const obj = (v: unknown): v is Record<string, unknown> =>
	v !== null && typeof v === 'object' && !Array.isArray(v);
const uuid = (v: unknown): v is string =>
	typeof v === 'string' &&
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const queue = (v: unknown): v is string =>
	typeof v === 'string' && /^jobs-[A-Za-z0-9][A-Za-z0-9_-]{0,57}$/.test(v);
const int = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const invalid = (): never => {
	throw Error('Invalid scoped queue autoscaling response.');
};
function reason(v: unknown): v is DecisionReason {
	return (
		v === 'scale_up' ||
		v === 'scale_down' ||
		v === 'steady' ||
		v === 'capacity_conflict' ||
		v === 'stale_telemetry' ||
		v === 'cooldown'
	);
}
export function validQueuePolicy(v: unknown): v is QueuePolicyInput {
	return (
		obj(v) &&
		queue(v.queueName) &&
		int(v.minWorkers, 1, 500) &&
		int(v.maxWorkers, v.minWorkers, 1000) &&
		int(v.targetJobsPerWorker, 1, 1000)
	);
}
function decision(v: unknown): QueuePolicy['policy']['lastDecision'] {
	if (v === null) return null;
	if (
		!obj(v) ||
		!reason(v.reason) ||
		(v.desiredWorkers !== null && !int(v.desiredWorkers, 1, 1000)) ||
		(v.memoryPressure !== null && typeof v.memoryPressure !== 'boolean') ||
		['scale_up', 'scale_down'].includes(v.reason) !== (v.desiredWorkers !== null)
	)
		invalid();
	return { reason: v.reason, desiredWorkers: v.desiredWorkers, memoryPressure: v.memoryPressure };
}
function intent(v: unknown): QueuePolicy['intent'] {
	if (v === null) return null;
	if (
		!obj(v) ||
		!uuid(v.id) ||
		!(v.status === 'queued' || v.status === 'applied' || v.status === 'superseded') ||
		!int(v.expectedWorkers, 0, 1000) ||
		!int(v.desiredWorkers, 1, 1000) ||
		v.expectedWorkers === v.desiredWorkers
	)
		invalid();
	return {
		id: v.id,
		status: v.status,
		expectedWorkers: v.expectedWorkers,
		desiredWorkers: v.desiredWorkers,
	};
}
export function parseQueuePolicy(v: unknown, id?: string): QueuePolicy {
	if (
		!obj(v) ||
		!uuid(v.id) ||
		(id !== undefined && v.id !== id) ||
		!queue(v.queueName) ||
		!int(v.version, 1, 2147483647) ||
		!(v.status === 'active' || v.status === 'paused' || v.status === 'degraded') ||
		!obj(v.policy)
	)
		invalid();
	const policy = v.policy;
	if (
		!validQueuePolicy(policy) ||
		policy.queueName !== v.queueName ||
		(policy.lastScaleAtMs !== null && !int(policy.lastScaleAtMs, 0, 8640000000000000))
	)
		invalid();
	return {
		id: v.id,
		queueName: v.queueName,
		version: v.version,
		status: v.status,
		policy: {
			queueName: policy.queueName,
			minWorkers: policy.minWorkers,
			maxWorkers: policy.maxWorkers,
			targetJobsPerWorker: policy.targetJobsPerWorker,
			lastScaleAtMs: policy.lastScaleAtMs,
			lastDecision: decision(policy.lastDecision),
		},
		intent: intent(v.intent),
	};
}
export function parseQueuePage(v: unknown) {
	if (
		!obj(v) ||
		!Array.isArray(v.items) ||
		v.items.length > 50 ||
		(v.nextCursor !== null && !queue(v.nextCursor))
	)
		invalid();
	const items = v.items.map((x: unknown) => {
		if (!obj(x) || !queue(x.queueName)) invalid();
		const policy = x.policy === null ? null : parseQueuePolicy(x.policy);
		if (policy && policy.queueName !== x.queueName) invalid();
		return { queueName: x.queueName, policy };
	});
	if (new Set(items.map((x) => x.queueName)).size !== items.length) invalid();
	return { items, nextCursor: v.nextCursor };
}
function endpoint(project: string, id?: string, action?: 'progress' | 'reconcile') {
	if (!/^[A-Za-z0-9_-]{1,255}$/.test(project) || (id !== undefined && !uuid(id)) || (action && !id))
		throw Error('Invalid project or scaling policy.');
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw Error('Invalid editor base.');
	base.pathname =
		base.pathname.replace(/\/?$/, '/') +
		'api/v2/nrj8n/queue-mode-worker-autoscaling/' +
		encodeURIComponent(project) +
		(id ? '/' + encodeURIComponent(id) : '') +
		(action ? '/' + action : '');
	return base;
}
async function request(
	url: URL,
	method?: 'POST' | 'PATCH',
	body?: unknown,
	key?: string,
): Promise<unknown> {
	if (method && !uuid(key)) throw Error('Invalid request key.');
	const response = await fetch(url, {
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
		...(method
			? {
					method,
					headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key ?? '' },
					body: JSON.stringify(body),
				}
			: {}),
	});
	if (!response.ok)
		throw Error(
			'Queue policy request failed (' + response.status + '). Refresh to verify current state.',
		);
	const v: unknown = await response.json();
	if (!obj(v) || !Object.hasOwn(v, 'data')) invalid();
	return v.data;
}
export async function queues(project: string, after?: string) {
	const u = endpoint(project);
	if (after) {
		if (!queue(after)) invalid();
		u.searchParams.set('after', after);
	}
	return parseQueuePage(await request(u));
}
export async function queueDetail(project: string, id: string) {
	return parseQueuePolicy(await request(endpoint(project, id)), id);
}
export async function createQueuePolicy(project: string, input: QueuePolicyInput, key: string) {
	if (!validQueuePolicy(input)) throw Error('Invalid bounded queue policy.');
	const value = await request(endpoint(project), 'POST', input, key);
	if (
		!obj(value) ||
		!obj(value.result) ||
		!uuid(value.result.id) ||
		!int(value.result.version, 1, 2147483647)
	)
		invalid();
	return value.result.id;
}
export async function mutateQueuePolicy(
	project: string,
	value: QueuePolicy,
	action: 'reconcile' | 'pause' | 'resume',
	key: string,
) {
	if (!['reconcile', 'pause', 'resume'].includes(action))
		throw Error('Unknown scaling policy action.');
	if (value.intent?.status === 'queued')
		throw Error('Previous scale intent is awaiting a provider receipt.');
	if (action === 'reconcile')
		await request(
			endpoint(project, value.id, 'reconcile'),
			'POST',
			{ version: value.version },
			key,
		);
	else
		await request(
			endpoint(project, value.id),
			'PATCH',
			{ version: value.version, paused: action === 'pause' },
			key,
		);
}
export const queueProgress = (project: string, id: string) =>
	endpoint(project, id, 'progress').href;
