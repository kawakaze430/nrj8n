import type { IWorkflowDb } from '@/Interface';
const record = (v: unknown): v is Record<string, unknown> =>
	v !== null && typeof v === 'object' && !Array.isArray(v);
export interface PreviewScope {
	projectId: string;
	workflowId: string;
	previewId: string;
}
export interface GitOpsDiff {
	source: IWorkflowDb | undefined;
	target: IWorkflowDb | undefined;
	baseArtifact: string;
	artifact: string;
	format: 'yaml' | 'typescript';
	sourceDigest: string;
	targetDigest: string;
}
export interface GitOpsPreview {
	status: 'queued' | 'preview_open' | 'promotion_requested' | 'promotion_queued';
	version: number;
	pullUrl?: string;
	headCommit?: string;
}
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
function graph(v: unknown, workflowId: string): IWorkflowDb | undefined {
	if (
		!record(v) ||
		v.id !== workflowId ||
		typeof v.name !== 'string' ||
		typeof v.active !== 'boolean' ||
		!record(v.connections) ||
		!Array.isArray(v.nodes) ||
		v.nodes.length > 500
	)
		return undefined;
	if (
		!v.nodes.every(
			(n) =>
				record(n) &&
				typeof n.id === 'string' &&
				typeof n.name === 'string' &&
				typeof n.type === 'string' &&
				typeof n.typeVersion === 'number' &&
				Array.isArray(n.position) &&
				n.position.length === 2 &&
				n.position.every((x) => typeof x === 'number' && Number.isFinite(x)) &&
				record(n.parameters),
		)
	)
		return undefined;
	return v as unknown as IWorkflowDb;
}
export function parseGitOpsDiff(raw: unknown, s: PreviewScope): GitOpsDiff {
	if (
		!record(raw) ||
		raw.id !== s.previewId ||
		raw.workspaceId !== s.projectId ||
		raw.workflowId !== s.workflowId ||
		typeof raw.baseArtifact !== 'string' ||
		typeof raw.artifact !== 'string' ||
		raw.baseArtifact.length > 1048576 ||
		raw.artifact.length > 1048576 ||
		!digest(raw.sourceDigest) ||
		!digest(raw.targetDigest) ||
		(raw.format !== 'yaml' && raw.format !== 'typescript')
	)
		throw Error('Invalid scoped GitOps diff.');
	return {
		source: graph(raw.source, s.workflowId),
		target: graph(raw.target, s.workflowId),
		baseArtifact: raw.baseArtifact,
		artifact: raw.artifact,
		format: raw.format,
		sourceDigest: raw.sourceDigest,
		targetDigest: raw.targetDigest,
	};
}
export function parseGitOpsPreview(raw: unknown, s: PreviewScope): GitOpsPreview {
	if (
		!record(raw) ||
		raw.id !== s.previewId ||
		raw.workspaceId !== s.projectId ||
		raw.workflowId !== s.workflowId ||
		typeof raw.version !== 'number' ||
		!Number.isSafeInteger(raw.version) ||
		raw.version < 1 ||
		(raw.status !== 'queued' &&
			raw.status !== 'preview_open' &&
			raw.status !== 'promotion_requested' &&
			raw.status !== 'promotion_queued')
	)
		throw Error('Invalid scoped GitOps preview.');
	let pullUrl: string | undefined, headCommit: string | undefined;
	if (
		record(raw.receipt) &&
		typeof raw.receipt.pullUrl === 'string' &&
		typeof raw.receipt.repository === 'string' &&
		typeof raw.receipt.pullNumber === 'number' &&
		typeof raw.receipt.headCommit === 'string' &&
		/^[a-f0-9]{40}$/.test(raw.receipt.headCommit)
	) {
		const url = new URL(raw.receipt.pullUrl);
		if (
			url.origin === 'https://github.com' &&
			!url.username &&
			!url.password &&
			!url.search &&
			!url.hash &&
			url.pathname === '/' + raw.receipt.repository + '/pull/' + raw.receipt.pullNumber
		) {
			pullUrl = url.href;
			headCommit = raw.receipt.headCommit;
		}
	}
	return { status: raw.status, version: raw.version, pullUrl, headCommit };
}
async function request(
	scope: Pick<PreviewScope, 'projectId' | 'workflowId'>,
	suffix: string,
	signal: AbortSignal,
	body?: unknown,
) {
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin || !scope.projectId || !scope.workflowId)
		throw Error('Native project and workflow required.');
	const url = new URL(
		base.pathname.replace(/\/?$/, '/') +
			'api/v2/nrj8n/gitops-workflow-as-code/' +
			encodeURIComponent(scope.projectId) +
			'/' +
			encodeURIComponent(scope.workflowId) +
			suffix,
		base.origin,
	);
	const response = await fetch(url, {
		method: body === undefined ? 'GET' : 'POST',
		credentials: 'same-origin',
		cache: 'no-store',
		signal,
		...(body === undefined
			? {}
			: { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
	});
	if (!response.ok)
		throw Error('GitOps API unavailable or access refused (' + response.status + ').');
	const raw: unknown = await response.json();
	if (!record(raw)) throw Error('Invalid GitOps API response.');
	return raw.data;
}
export async function loadGitOpsPreview(scope: PreviewScope, signal: AbortSignal) {
	const suffix = '/' + encodeURIComponent(scope.previewId),
		[p, d] = await Promise.all([
			request(scope, suffix, signal),
			request(scope, suffix + '/diff', signal),
		]);
	return { preview: parseGitOpsPreview(p, scope), diff: parseGitOpsDiff(d, scope) };
}
export async function createGitOpsPreview(
	scope: Pick<PreviewScope, 'projectId' | 'workflowId'>,
	profileRef: string,
	baseRevisionDigest: string,
	targetRevisionDigest: string,
	key: string,
	signal: AbortSignal,
) {
	if (!profileRef || !digest(baseRevisionDigest) || !digest(targetRevisionDigest))
		throw Error('Trusted profile and exact revision digests required.');
	const raw = await request(scope, '', signal, {
		idempotencyKey: key,
		input: {
			workspaceId: scope.projectId,
			workflowId: scope.workflowId,
			profileRef,
			baseRevisionDigest,
			targetRevisionDigest,
		},
	});
	if (
		!record(raw) ||
		!record(raw.result) ||
		typeof raw.result.id !== 'string' ||
		!/^[a-f0-9-]{36}$/.test(raw.result.id) ||
		raw.result.status !== 'queued'
	)
		throw Error('Invalid preview queue receipt.');
	return raw.result.id;
}
export async function requestGitOpsPromotion(
	scope: PreviewScope,
	version: number,
	expectedActiveDigest: string | null,
	key: string,
	signal: AbortSignal,
) {
	if (expectedActiveDigest !== null && !digest(expectedActiveDigest))
		throw Error('Exact active digest required.');
	const raw = await request(scope, '/' + encodeURIComponent(scope.previewId), signal, {
		action: 'request-promotion',
		idempotencyKey: key,
		input: { action: 'request-promotion', version, expectedActiveDigest },
	});
	if (
		!record(raw) ||
		!record(raw.result) ||
		raw.result.id !== scope.previewId ||
		raw.result.status !== 'promotion_requested'
	)
		throw Error('Invalid promotion request receipt.');
}
