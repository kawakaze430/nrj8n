export type HandoffVote = 'approve_and_resume' | 'cancel_checkpoint';
type Status = 'suspended' | 'resume_requested' | 'resumed' | 'cancelled';
type Source = 'r38_open_jarvis' | 'r40_plane_agent';
export type HandoffSnapshot = {
	handoffId: string;
	version: number;
	status: Status;
	sourceSystem: Source;
	agentSessionId: string;
	requiredApprovals: number;
	approvals: number;
	ownApproval: boolean;
	canApprove: boolean;
	canCancel: boolean;
	callbackExpiresAtMs: number;
	vmStoppedAtMs: number;
	receiptStatus: 'resumed' | 'cancelled' | null;
	resumedAt: string | null;
	idleVmMinutesBurned: number | null;
	zeroIdleTargetMet: boolean | null;
};
const record = (v: unknown): v is Record<string, unknown> =>
	v !== null && typeof v === 'object' && !Array.isArray(v);
const uuid = (v: unknown): v is string =>
	typeof v === 'string' &&
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const integer = (v: unknown): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const timestamp = (v: unknown): v is number => integer(v) && v > 0 && v <= 8640000000000000;
const status = (v: unknown): v is Status =>
	v === 'suspended' || v === 'resume_requested' || v === 'resumed' || v === 'cancelled';
const source = (v: unknown): v is Source => v === 'r38_open_jarvis' || v === 'r40_plane_agent';
function invalid(): never {
	throw Error('Invalid verified handoff response.');
}
function parseApproval(v: Record<string, unknown>) {
	if (
		!integer(v.requiredApprovals) ||
		v.requiredApprovals < 1 ||
		v.requiredApprovals > 10 ||
		!integer(v.approvals) ||
		v.approvals > v.requiredApprovals ||
		typeof v.ownApproval !== 'boolean' ||
		typeof v.canApprove !== 'boolean' ||
		typeof v.canCancel !== 'boolean'
	)
		invalid();
	if (
		(v.ownApproval && v.approvals === 0) ||
		(v.canApprove && (!v.canCancel || v.ownApproval)) ||
		(v.status !== 'suspended' && (v.canApprove || v.canCancel)) ||
		(v.status === 'suspended' && v.approvals >= v.requiredApprovals) ||
		(['resume_requested', 'resumed'].includes(String(v.status)) &&
			v.approvals !== v.requiredApprovals)
	)
		invalid();
	return {
		requiredApprovals: v.requiredApprovals,
		approvals: v.approvals,
		ownApproval: v.ownApproval,
		canApprove: v.canApprove,
		canCancel: v.canCancel,
	};
}
function parseReceipt(
	v: Record<string, unknown>,
): Pick<
	HandoffSnapshot,
	'receiptStatus' | 'resumedAt' | 'idleVmMinutesBurned' | 'zeroIdleTargetMet'
> {
	if (v.receiptStatus !== null && v.receiptStatus !== 'resumed' && v.receiptStatus !== 'cancelled')
		invalid();
	if (
		(v.receiptStatus !== null && v.status !== v.receiptStatus) ||
		(v.status === 'resumed' && v.receiptStatus !== 'resumed')
	)
		invalid();
	if (
		v.status === 'resumed'
			? typeof v.resumedAt !== 'string' || !Number.isFinite(Date.parse(v.resumedAt))
			: v.resumedAt !== null
	)
		invalid();
	if (v.receiptStatus === null) {
		if (v.idleVmMinutesBurned !== null || v.zeroIdleTargetMet !== null) invalid();
		return {
			receiptStatus: null,
			resumedAt: null,
			idleVmMinutesBurned: null,
			zeroIdleTargetMet: null,
		};
	}
	if (
		typeof v.idleVmMinutesBurned !== 'number' ||
		!Number.isFinite(v.idleVmMinutesBurned) ||
		v.idleVmMinutesBurned < 0 ||
		v.zeroIdleTargetMet !== (v.idleVmMinutesBurned === 0)
	)
		invalid();
	return {
		receiptStatus: v.receiptStatus,
		resumedAt: typeof v.resumedAt === 'string' ? v.resumedAt : null,
		idleVmMinutesBurned: v.idleVmMinutesBurned,
		zeroIdleTargetMet: v.idleVmMinutesBurned === 0,
	};
}
export function parseHandoff(v: unknown, id?: string): HandoffSnapshot {
	if (
		!record(v) ||
		!uuid(v.handoffId) ||
		(id !== undefined && v.handoffId !== id) ||
		!integer(v.version) ||
		v.version < 1 ||
		!status(v.status) ||
		!source(v.sourceSystem) ||
		typeof v.agentSessionId !== 'string' ||
		!v.agentSessionId ||
		v.agentSessionId.length > 255 ||
		!timestamp(v.callbackExpiresAtMs) ||
		!timestamp(v.vmStoppedAtMs)
	)
		invalid();
	return {
		handoffId: v.handoffId,
		version: v.version,
		status: v.status,
		sourceSystem: v.sourceSystem,
		agentSessionId: v.agentSessionId,
		callbackExpiresAtMs: v.callbackExpiresAtMs,
		vmStoppedAtMs: v.vmStoppedAtMs,
		...parseApproval(v),
		...parseReceipt(v),
	};
}
export function canDecide(v: HandoffSnapshot, vote: HandoffVote, now = Date.now()) {
	return (
		v.status === 'suspended' &&
		now < v.callbackExpiresAtMs &&
		(vote === 'approve_and_resume' ? v.canApprove : vote === 'cancel_checkpoint' && v.canCancel)
	);
}
export function parseHandoffPage(v: unknown) {
	if (
		!record(v) ||
		!Array.isArray(v.entries) ||
		v.entries.length > 50 ||
		(v.nextCursor !== null && !uuid(v.nextCursor))
	)
		invalid();
	const entries = v.entries.map((entry: unknown) => parseHandoff(entry));
	if (new Set(entries.map((entry) => entry.handoffId)).size !== entries.length) invalid();
	return { entries, nextCursor: v.nextCursor };
}
export function handoffEndpoint(project: string, id?: string, decision = false) {
	if (
		!/^[A-Za-z0-9_-]{1,255}$/.test(project) ||
		(id !== undefined && !uuid(id)) ||
		(decision && !id)
	)
		throw Error('Invalid native handoff scope.');
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw Error('Invalid editor base.');
	return new URL(
		base.pathname.replace(/\/?$/, '/') +
			'r03/v1/workflows/' +
			encodeURIComponent(project) +
			'/handoffs' +
			(id ? '/' + encodeURIComponent(id) : '') +
			(decision ? '/decision' : ''),
		base.origin,
	);
}
async function request(url: URL, init?: RequestInit): Promise<unknown> {
	const response = await fetch(url, {
		credentials: 'same-origin',
		redirect: 'error',
		cache: 'no-store',
		...init,
	});
	if (!response.ok)
		throw Error(
			'Verified handoff request failed (' +
				response.status +
				'). Refresh to confirm the latest state.',
		);
	const value: unknown = await response.json();
	if (!record(value) || !Object.hasOwn(value, 'data')) invalid();
	return value.data;
}
export async function handoffPage(project: string, after?: string) {
	const url = handoffEndpoint(project);
	if (after) {
		if (!uuid(after)) throw Error('Invalid handoff cursor.');
		url.searchParams.set('after', after);
	}
	return parseHandoffPage(await request(url));
}
export async function handoffDetail(project: string, id: string) {
	return parseHandoff(await request(handoffEndpoint(project, id)), id);
}
export async function handoffDecision(
	project: string,
	current: HandoffSnapshot,
	vote: HandoffVote,
	key: string,
	reviewerNote: string,
) {
	if (!canDecide(current, vote) || !uuid(key) || reviewerNote.length > 500)
		throw Error('Decision is unavailable for this assigned reviewer.');
	await request(handoffEndpoint(project, current.handoffId, true), {
		method: 'POST',
		headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key },
		body: JSON.stringify({
			version: current.version,
			resumeAction: vote,
			...(reviewerNote ? { reviewerNote } : {}),
		}),
	});
}
