export type Vote = 'approve' | 'reject' | 'escalate';
export type ApprovalStatus = 'pending' | 'escalated' | 'approved' | 'rejected';
export type ApprovalSnapshot = {
	id: string;
	workflowId: string;
	nodeId: string;
	title: string;
	status: ApprovalStatus;
	version: number;
	lamportClock: number;
	requiredQuorum: number;
	approvals: number;
	decisionCount: number;
	ownDecision: Vote | null;
	canVote: boolean;
	expired: boolean;
	expiresAt: string;
	quorumMet: boolean;
};
type Scope = { project: string; workflow: string };
const record = (v: unknown): v is Record<string, unknown> =>
	v !== null && typeof v === 'object' && !Array.isArray(v);
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:-]{1,255}$/.test(v) && v !== '.' && v !== '..';
const uuid = (v: unknown): v is string =>
	typeof v === 'string' &&
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const uint = (v: unknown): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const vote = (v: unknown): v is Vote => v === 'approve' || v === 'reject' || v === 'escalate';
export function parseApproval(v: unknown, workflow: string, id?: string): ApprovalSnapshot {
	if (
		!record(v) ||
		!uuid(v.id) ||
		(id !== undefined && id !== v.id) ||
		v.workflowId !== workflow ||
		!ref(v.nodeId) ||
		typeof v.title !== 'string' ||
		v.title.length < 1 ||
		v.title.length > 512 ||
		!(
			v.status === 'pending' ||
			v.status === 'escalated' ||
			v.status === 'approved' ||
			v.status === 'rejected'
		) ||
		!uint(v.version) ||
		v.version < 1 ||
		!uint(v.lamportClock) ||
		!uint(v.requiredQuorum) ||
		v.requiredQuorum < 1 ||
		v.requiredQuorum > 20 ||
		!uint(v.approvals) ||
		!uint(v.decisionCount) ||
		v.decisionCount !== v.version - 1 ||
		v.approvals > v.decisionCount ||
		(v.ownDecision !== null && !vote(v.ownDecision)) ||
		typeof v.canVote !== 'boolean' ||
		typeof v.expired !== 'boolean' ||
		typeof v.expiresAt !== 'string' ||
		!Number.isFinite(Date.parse(v.expiresAt)) ||
		typeof v.quorumMet !== 'boolean' ||
		v.quorumMet !== (v.status === 'approved') ||
		(v.quorumMet && v.approvals < v.requiredQuorum) ||
		(v.canVote &&
			(v.expired || v.ownDecision !== null || v.status === 'approved' || v.status === 'rejected'))
	)
		throw Error('Invalid scoped approval snapshot.');
	return {
		id: v.id,
		workflowId: workflow,
		nodeId: v.nodeId,
		title: v.title,
		status: v.status,
		version: v.version,
		lamportClock: v.lamportClock,
		requiredQuorum: v.requiredQuorum,
		approvals: v.approvals,
		decisionCount: v.decisionCount,
		ownDecision: v.ownDecision,
		canVote: v.canVote,
		expired: v.expired,
		expiresAt: v.expiresAt,
		quorumMet: v.quorumMet,
	};
}
function endpoint(scope: Scope, id?: string, action?: 'decision' | 'progress') {
	if (!ref(scope.project) || !ref(scope.workflow) || (id !== undefined && !uuid(id)))
		throw Error('Select valid workspace, workflow and approval IDs.');
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw Error('Invalid application base path.');
	const path =
		base.pathname.replace(/\/?$/, '/') +
		'api/v2/nrj8n/human-in-the-loop-approval-nodes/' +
		[scope.project, scope.workflow].map(encodeURIComponent).join('/') +
		(id ? '/' + encodeURIComponent(id) : '') +
		(action ? '/' + action : '');
	return new URL(path, base.origin);
}
async function request(url: URL, init?: RequestInit): Promise<unknown> {
	const response = await fetch(url, {
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
		...init,
	});
	if (!response.ok) throw Error('Approval request failed: ' + response.status);
	const v: unknown = await response.json();
	if (!record(v) || !Object.hasOwn(v, 'data')) throw Error('Invalid approval response.');
	return v.data;
}
export async function inbox(scope: Scope, after?: string) {
	const u = endpoint(scope);
	if (after) {
		if (!uuid(after)) throw Error('Invalid approval cursor.');
		u.searchParams.set('after', after);
	}
	const v = await request(u);
	if (
		!record(v) ||
		!Array.isArray(v.items) ||
		v.items.length > 50 ||
		(v.nextCursor !== null && !uuid(v.nextCursor))
	)
		throw Error('Invalid inbox page.');
	return {
		items: v.items.map((item: unknown) => parseApproval(item, scope.workflow)),
		nextCursor: v.nextCursor,
	};
}
export async function detail(scope: Scope, id: string) {
	return parseApproval(await request(endpoint(scope, id)), scope.workflow, id);
}
export async function decide(
	scope: Scope,
	current: ApprovalSnapshot,
	decision: Vote,
	key: string,
	comment: string,
) {
	if (!current.canVote || !vote(decision) || !key || comment.length > 4096)
		throw Error('This assigned approval is not available for a new vote.');
	await request(endpoint(scope, current.id, 'decision'), {
		method: 'POST',
		headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key },
		body: JSON.stringify({
			version: current.version,
			decision,
			lamportClock: current.lamportClock,
			...(comment ? { comment } : {}),
		}),
	});
}
export const progressUrl = (scope: Scope, id: string) => endpoint(scope, id, 'progress').href;
