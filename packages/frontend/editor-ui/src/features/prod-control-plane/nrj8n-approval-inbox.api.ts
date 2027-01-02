import { getBrowserId } from '@n8n/constants';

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
function endpoint(scope: Scope, id?: string, action?: 'decision' | 'progress' | 'stream-ticket') {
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
class ApprovalAccessError extends Error {}
class InvalidProgressError extends Error {}

async function request(url: URL, init?: RequestInit): Promise<unknown> {
	const headers = new Headers(init?.headers);
	headers.set('browser-id', getBrowserId());
	const response = await fetch(url, {
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
		...init,
		headers,
	});
	if (response.status === 401 || response.status === 403) throw new ApprovalAccessError('Approval access denied.');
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

const deltaFields = new Set([
	'status', 'version', 'lamportClock', 'approvals', 'decisionCount',
	'ownDecision', 'canVote', 'expired', 'quorumMet',
]);
const finished = (s: ApprovalSnapshot) => s.expired || s.status === 'approved' || s.status === 'rejected';

export function parseApprovalFrame(data: unknown, current: ApprovalSnapshot): ApprovalSnapshot {
	if (!(data instanceof ArrayBuffer) || data.byteLength > 16384) throw new InvalidProgressError('Invalid binary approval frame.');
	try {
		const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data));
		if (!record(value) || value.schemaVersion !== 1 || value.id !== current.id ||
			value.baseVersion !== current.version || !uint(value.version) || value.version < current.version ||
			!uint(value.lamportClock) || value.lamportClock < current.lamportClock)
			throw Error('Approval version mismatch.');
		let next: ApprovalSnapshot;
		if (value.kind === 'snapshot') next = parseApproval(value.snapshot, current.workflowId, current.id);
		else if (value.kind === 'delta' && value.version === current.version + 1 &&
			value.lamportClock > current.lamportClock && record(value.delta) &&
			Object.keys(value.delta).length === deltaFields.size &&
			Object.keys(value.delta).every(key => deltaFields.has(key))) {
			next = parseApproval({ ...current, ...value.delta }, current.workflowId, current.id);
		} else throw Error('Invalid approval delta.');
		if (next.version !== value.version || next.lamportClock !== value.lamportClock)
			throw Error('Approval frame mismatch.');
		return next;
	} catch { throw new InvalidProgressError('Invalid approval progress; refresh required.'); }
}

async function openSocket(scope: Scope, current: ApprovalSnapshot, signal: AbortSignal) {
	const value = await request(endpoint(scope, current.id, 'stream-ticket'), {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ schemaVersion: 1, afterVersion: current.version }),
		signal,
	});
	if (!record(value) || value.schemaVersion !== 1 || typeof value.ticket !== 'string' ||
		!/^[a-f0-9]{64}$/.test(value.ticket)) throw new InvalidProgressError('Invalid approval stream ticket.');
	if (signal.aborted) throw new Error('Approval stream stopped.');
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw new InvalidProgressError('Invalid application base.');
	const url = new URL(base.pathname.replace(/\/?$/, '/') + 'api/v2/nrj8n/human-in-the-loop-approval-nodes/ws', base.origin);
	url.protocol = base.protocol === 'https:' ? 'wss:' : 'ws:';
	const socket = new WebSocket(url, ['nrj8n-f03-v1', 'nrj8n-f03-ticket.' + value.ticket]);
	socket.binaryType = 'arraybuffer';
	return socket;
}

async function socketProgress(
	scope: Scope, current: () => ApprovalSnapshot, update: (value: ApprovalSnapshot) => void,
	status: (value: string) => void, signal: AbortSignal,
) {
	const socket = await openSocket(scope, current(), signal);
	await new Promise<void>((resolve, reject) => {
		let opened = false;
		const timer = setTimeout(() => complete(new Error('Approval socket connection timed out.')), 2500);
		const complete = (error?: Error) => {
			clearTimeout(timer);
			signal.removeEventListener('abort', stop);
			socket.onopen = null;
			socket.onmessage = null;
			socket.onerror = null;
			socket.onclose = null;
			if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) socket.close();
			if (error) reject(error);
			else resolve();
		};
		const stop = () => complete();
		signal.addEventListener('abort', stop, { once: true });
		socket.onopen = () => { opened = true; clearTimeout(timer); status('Live · binary WebSocket'); };
		socket.onmessage = (event: MessageEvent<unknown>) => {
			if (signal.aborted) return stop();
			try {
				update(parseApprovalFrame(event.data, current()));
				if (finished(current())) stop();
			} catch (error) { complete(error instanceof Error ? error : new InvalidProgressError('Invalid progress.')); }
		};
		socket.onerror = () => complete(new Error('Approval WebSocket unavailable.'));
		socket.onclose = event => {
			if (event.code === 1008) complete(new ApprovalAccessError('Approval stream access denied.'));
			else if (!opened || event.code !== 1000) complete(new Error('Approval WebSocket disconnected.'));
			else complete();
		};
		if (signal.aborted) stop();
	});
}

/** Same native authorization and browser binding as the REST snapshot. No
 * EventSource browser-id exemption or untrusted alternate endpoint. */
async function sseProgress(
	scope: Scope, current: () => ApprovalSnapshot, update: (value: ApprovalSnapshot) => void,
	status: (value: string) => void, signal: AbortSignal,
) {
	const response = await fetch(endpoint(scope, current().id, 'progress'), {
		credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal,
		headers: { 'browser-id': getBrowserId(), 'Last-Event-ID': String(current().version) },
	});
	if (response.status === 401 || response.status === 403 || response.status === 404)
		throw new ApprovalAccessError('Approval access denied.');
	if (!response.ok || !response.body || !response.headers.get('content-type')?.includes('text/event-stream'))
		throw new Error('Approval fallback unavailable.');
	status('Live · authenticated SSE fallback');
	const reader = response.body.getReader(), decoder = new TextDecoder('utf-8', { fatal: true });
	let buffer = '';
	try {
		while (!signal.aborted && !finished(current())) {
			const part = await reader.read();
			if (part.done) break;
			buffer += decoder.decode(part.value, { stream: true });
			if (buffer.length > 32768) throw new InvalidProgressError('Oversized approval progress.');
			let split: number;
			while ((split = buffer.indexOf('\n\n')) >= 0) {
				const event = buffer.slice(0, split);
				buffer = buffer.slice(split + 2);
				if (!event.split('\n').includes('event: progress')) continue;
				const body = event.split('\n').filter(line => line.startsWith('data: ')).map(line => line.slice(6)).join('\n');
				try { update(parseApproval(JSON.parse(body) as unknown, scope.workflow, current().id)); }
				catch { throw new InvalidProgressError('Invalid fallback progress; refresh required.'); }
			}
		}
	} finally {
		await reader.cancel().catch(() => {});
		reader.releaseLock();
	}
}

export function watchApprovalProgress(
	scope: Scope, initial: ApprovalSnapshot, onSnapshot: (value: ApprovalSnapshot) => void,
	onStatus: (value: string) => void,
) {
	const controller = new AbortController();
	const { signal } = controller;
	let latest = initial;
	const update = (value: ApprovalSnapshot) => {
		if (signal.aborted || value.version < latest.version || value.lamportClock < latest.lamportClock) return;
		latest = value;
		onSnapshot(value);
	};
	const read = () => latest;
	const run = async () => {
		while (!signal.aborted && !finished(latest)) {
			try {
				onStatus('Connecting');
				await socketProgress(scope, read, update, onStatus, signal);
			} catch (error) {
				if (signal.aborted) return;
				if (error instanceof ApprovalAccessError || error instanceof InvalidProgressError) throw error;
				try {
					await sseProgress(scope, read, update, onStatus, signal);
				} catch (fallback) {
					if (signal.aborted) return;
					if (fallback instanceof ApprovalAccessError || fallback instanceof InvalidProgressError) throw fallback;
					onStatus('Connection unavailable; reconnecting.');
					await new Promise<void>(resolve => setTimeout(resolve, 2000));
				}
			}
			if (!signal.aborted && !finished(latest)) await new Promise<void>(resolve => setTimeout(resolve, 250));
		}
	};
	run().catch(error => {
		if (!signal.aborted) onStatus(error instanceof Error ? error.message : 'Progress unavailable.');
	});
	return () => controller.abort();
}
