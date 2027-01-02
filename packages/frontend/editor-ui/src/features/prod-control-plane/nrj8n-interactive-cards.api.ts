export type CardAction = 'approve' | 'reject' | 'edit';
type PreviewKind = 'email_draft' | 'sql_mutation' | 'invoice_amount' | 'pr_diff';
export type CardSummary = {
	cardId: string;
	approvalId: string;
	approvalVersion: number;
	previewKind: PreviewKind;
	expiresAtMs: number;
};
export type CardReview = CardSummary & { title: string; preview: string; token: string };
type Scope = { project: string; workflow: string };
const obj = (v: unknown): v is Record<string, unknown> =>
	v !== null && typeof v === 'object' && !Array.isArray(v);
const uuid = (v: unknown): v is string =>
	typeof v === 'string' &&
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:-]{1,160}$/.test(v) && v !== '.' && v !== '..';
const hex = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const int = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const kind = (v: unknown): v is PreviewKind =>
	v === 'email_draft' || v === 'sql_mutation' || v === 'invoice_amount' || v === 'pr_diff';
const action = (v: unknown): v is CardAction => v === 'approve' || v === 'reject' || v === 'edit';
const invalid = (): never => {
	throw Error('Invalid assigned card response.');
};
export function parseCardSummary(v: unknown): CardSummary {
	if (
		!obj(v) ||
		!uuid(v.cardId) ||
		!ref(v.approvalId) ||
		!int(v.approvalVersion, 1, 2147483647) ||
		!kind(v.previewKind) ||
		!int(v.expiresAtMs, 1, 8640000000000000)
	)
		invalid();
	return {
		cardId: v.cardId,
		approvalId: v.approvalId,
		approvalVersion: v.approvalVersion,
		previewKind: v.previewKind,
		expiresAtMs: v.expiresAtMs,
	};
}
export function parseCardPage(v: unknown) {
	if (
		!obj(v) ||
		!Array.isArray(v.items) ||
		v.items.length > 50 ||
		(v.nextCursor !== null && !uuid(v.nextCursor))
	)
		invalid();
	const items = v.items.map((card: unknown) => parseCardSummary(card));
	if (new Set(items.map((card) => card.cardId)).size !== items.length) invalid();
	return { items, nextCursor: v.nextCursor };
}
export function parseCardReview(v: unknown, expected: CardSummary): CardReview {
	const card = parseCardSummary(v);
	if (
		card.cardId !== expected.cardId ||
		card.approvalId !== expected.approvalId ||
		card.approvalVersion !== expected.approvalVersion ||
		card.previewKind !== expected.previewKind ||
		card.expiresAtMs !== expected.expiresAtMs ||
		!obj(v) ||
		!obj(v.rendered)
	)
		invalid();
	const r = v.rendered;
	if (
		r.channel !== 'web' ||
		typeof r.title !== 'string' ||
		r.title.length > 512 ||
		typeof r.plainText !== 'string' ||
		r.plainText.length < 4 ||
		r.plainText.length > 8000 ||
		!Array.isArray(r.actions) ||
		r.actions.length !== 3
	)
		invalid();
	const seen = new Set<CardAction>();
	let token = '';
	for (const a of r.actions as unknown[]) {
		if (
			!obj(a) ||
			!action(a.action) ||
			seen.has(a.action) ||
			typeof a.token !== 'string' ||
			!a.token.startsWith(card.cardId + '.') ||
			!hex(a.token.slice(37)) ||
			(token && token !== a.token)
		)
			invalid();
		seen.add(a.action);
		token = a.token;
	}
	return { ...card, title: r.title, preview: r.plainText, token };
}
function endpoint(scope: Scope, suffix: string) {
	if (!ref(scope.project) || !ref(scope.workflow))
		throw Error('Select valid project and workflow.');
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw Error('Invalid editor base.');
	base.pathname =
		base.pathname.replace(/\/?$/, '/') +
		'api/v2/nrj8n/multi-channel-interactive-hitl-approval-cards/' +
		encodeURIComponent(scope.project) +
		'/' +
		encodeURIComponent(scope.workflow) +
		'/' +
		suffix;
	return base;
}
async function request(url: URL, init?: RequestInit): Promise<unknown> {
	const res = await fetch(url, {
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
		...init,
	});
	if (!res.ok)
		throw Error(
			'Card request failed (' + res.status + '). Refresh to verify current approval state.',
		);
	const v: unknown = await res.json();
	if (!obj(v) || !Object.hasOwn(v, 'data')) invalid();
	return v.data;
}
export async function cardInbox(scope: Scope, after?: string) {
	const url = endpoint(scope, 'web-inbox');
	if (after) {
		if (!uuid(after)) invalid();
		url.searchParams.set('after', after);
	}
	return parseCardPage(await request(url));
}
export async function cardReview(scope: Scope, current: CardSummary) {
	if (!uuid(current.cardId)) invalid();
	return parseCardReview(
		await request(endpoint(scope, 'cards/' + current.cardId + '/web-review')),
		current,
	);
}
export function canConfirmCard(
	current: CardReview,
	decision: CardAction,
	summary: string,
	now = Date.now(),
) {
	return (
		action(decision) &&
		now < current.expiresAtMs &&
		(decision === 'edit'
			? summary.trim().length >= 4 && summary.trim().length <= 1000
			: summary === '')
	);
}
export async function submitCard(
	scope: Scope,
	current: CardReview,
	decision: CardAction,
	summary: string,
	key: string,
) {
	if (!canConfirmCard(current, decision, summary) || !uuid(key) || !ref(current.approvalId))
		throw Error('Card action unavailable.');
	const result = await request(
		endpoint(scope, 'approvals/' + encodeURIComponent(current.approvalId) + '/web-decision'),
		{
			method: 'POST',
			headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key },
			body: JSON.stringify({
				token: current.token,
				action: decision,
				...(decision === 'edit' ? { editSummary: summary.trim() } : {}),
			}),
		},
	);
	if (!obj(result) || !obj(result.result)) invalid();
	const r = result.result;
	if (
		r.approvalId !== current.approvalId ||
		!int(r.approvalVersion, current.approvalVersion + 1, 2147483647) ||
		!hex(r.decisionDigest) ||
		!hex(r.auditSignature) ||
		!int(r.decidedAtMs, 1, 8640000000000000) ||
		(decision === 'approve'
			? r.outcome !== 'pending' && r.outcome !== 'approved'
			: decision === 'edit'
				? r.outcome !== 'edit_requested'
				: r.outcome !== 'rejected')
	)
		invalid();
	return {
		outcome: r.outcome as 'pending' | 'approved' | 'rejected' | 'edit_requested',
		approvalId: r.approvalId,
		approvalVersion: r.approvalVersion,
	};
}
