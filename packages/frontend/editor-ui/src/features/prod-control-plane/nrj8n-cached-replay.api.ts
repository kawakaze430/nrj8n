export type ReplayStep = {
	stepIndex: number;
	nodeId: string;
	kind: 'llm' | 'tool' | 'state';
	providerId: string;
};
export type ReplayTimeline = {
	id: string;
	version: number;
	executionId: string;
	workflowRevision: string;
	journalDigest: string;
	fromStep: number;
	patched: boolean;
	frames: ReplayStep[];
};
export type ReplayMetrics = {
	cachedReads: number;
	rejectedInvocations: number;
	fromStep: number;
	nextStep: number;
	complete: boolean;
	replayMs: number;
	liveCalls: 0;
};
const record = (v: unknown): v is Record<string, unknown> =>
	v !== null && typeof v === 'object' && !Array.isArray(v);
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v) && v !== '.' && v !== '..';
const id = (v: unknown): v is string =>
	typeof v === 'string' &&
	/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const nonnegative = (v: unknown): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const positive = (v: unknown): v is number => nonnegative(v) && v > 0;
export function parseTimeline(
	value: unknown,
	snapshotId: string,
	executionId: string,
	version?: number,
): ReplayTimeline {
	if (
		!record(value) ||
		value.id !== snapshotId ||
		value.executionId !== executionId ||
		!positive(value.version) ||
		(version !== undefined && version !== value.version) ||
		!digest(value.workflowRevision) ||
		!digest(value.journalDigest) ||
		!nonnegative(value.fromStep) ||
		typeof value.patched !== 'boolean' ||
		!Array.isArray(value.frames) ||
		value.frames.length < 1 ||
		value.frames.length > 100 ||
		value.fromStep >= value.frames.length
	)
		throw Error('Invalid scoped replay timeline.');
	const frames = value.frames.map((item: unknown, i: number): ReplayStep => {
		if (
			!record(item) ||
			item.stepIndex !== i ||
			!ref(item.nodeId) ||
			!ref(item.providerId) ||
			(item.kind !== 'llm' && item.kind !== 'tool' && item.kind !== 'state')
		)
			throw Error('Invalid replay frame metadata.');
		return { stepIndex: i, nodeId: item.nodeId, providerId: item.providerId, kind: item.kind };
	});
	return {
		id: snapshotId,
		executionId,
		version: value.version,
		workflowRevision: value.workflowRevision,
		journalDigest: value.journalDigest,
		fromStep: value.fromStep,
		patched: value.patched,
		frames,
	};
}
export function parseReplayMetrics(value: unknown, timeline: ReplayTimeline): ReplayMetrics {
	if (
		timeline.patched ||
		!record(value) ||
		value.id !== timeline.id ||
		value.version !== timeline.version ||
		value.fromStep !== timeline.fromStep ||
		value.nextStep !== timeline.frames.length ||
		value.cachedReads !== timeline.frames.length - timeline.fromStep ||
		value.rejectedInvocations !== 0 ||
		value.complete !== true ||
		value.liveCalls !== 0 ||
		typeof value.replayMs !== 'number' ||
		!Number.isFinite(value.replayMs) ||
		value.replayMs < 0
	)
		throw Error('Invalid cache replay result.');
	return {
		cachedReads: value.cachedReads as number,
		rejectedInvocations: 0,
		fromStep: timeline.fromStep,
		nextStep: timeline.frames.length,
		complete: true,
		replayMs: value.replayMs,
		liveCalls: 0,
	};
}
type Scope = { project: string; workflow: string; execution: string };
function endpoint(scope: Scope, snapshotId?: string, action?: 'forks' | 'verify') {
	if (
		![scope.project, scope.workflow, scope.execution].every(ref) ||
		(snapshotId !== undefined && !id(snapshotId))
	)
		throw Error('Select valid workspace, workflow, execution and snapshot IDs.');
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw Error('Invalid application base path.');
	const path =
		base.pathname.replace(/\/?$/, '/') +
		'api/v2/nrj8n/cached-llm-replay/' +
		[scope.project, scope.workflow, scope.execution].map(encodeURIComponent).join('/') +
		'/snapshots';
	return new URL(
		path + (snapshotId ? '/' + encodeURIComponent(snapshotId) : '') + (action ? '/' + action : ''),
		base.origin,
	);
}
async function request(url: URL, init?: RequestInit): Promise<unknown> {
	const response = await fetch(url, {
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
		...init,
	});
	if (!response.ok) throw Error('Cached replay request failed: ' + response.status);
	const value: unknown = await response.json();
	if (!record(value) || !Object.hasOwn(value, 'data'))
		throw Error('Invalid cached replay response.');
	return value.data;
}
const post = (value: unknown, key?: string): RequestInit => ({
	method: 'POST',
	headers: { 'Content-Type': 'application/json', ...(key ? { 'Idempotency-Key': key } : {}) },
	body: JSON.stringify(value),
});
export async function capture(scope: Scope, fromStep: number, key: string) {
	if (!nonnegative(fromStep) || fromStep > 99 || !key) throw Error('Invalid replay start step.');
	const value = await request(endpoint(scope), post({ replayFromStep: fromStep }, key));
	if (
		!record(value) ||
		!record(value.result) ||
		!id(value.result.id) ||
		value.result.version !== 1 ||
		!positive(value.result.frameCount) ||
		value.result.frameCount > 100 ||
		!digest(value.result.traceDigest)
	)
		throw Error('Invalid capture result.');
	return value.result.id;
}
export async function timeline(scope: Scope, snapshotId: string, version?: number) {
	const url = endpoint(scope, snapshotId);
	if (version !== undefined) {
		if (!positive(version)) throw Error('Invalid historical version.');
		url.searchParams.set('version', String(version));
	}
	return parseTimeline(await request(url), snapshotId, scope.execution, version);
}
export async function fork(
	scope: Scope,
	current: ReplayTimeline,
	fromStep: number,
	patch: unknown,
	key: string,
) {
	if (!nonnegative(fromStep) || fromStep >= current.frames.length || !key)
		throw Error('Invalid fork start step.');
	const value = await request(
		endpoint(scope, current.id, 'forks'),
		post(
			{
				version: current.version,
				replayFromStep: fromStep,
				...(patch === undefined ? {} : { patchedNodeState: patch }),
			},
			key,
		),
	);
	if (
		!record(value) ||
		!record(value.result) ||
		value.result.id !== current.id ||
		value.result.version !== current.version + 1 ||
		value.result.fromStep !== fromStep
	)
		throw Error('Invalid fork result.');
	return current.version + 1;
}
export async function verifyRecorded(scope: Scope, current: ReplayTimeline) {
	if (current.patched) throw Error('Patched state requires the deterministic execution adapter.');
	return parseReplayMetrics(
		await request(endpoint(scope, current.id, 'verify'), post({ version: current.version })),
		current,
	);
}
