export interface ShadowMetrics {
	latencyMs: number;
	costMicros: number;
	tokens: number;
	jsonValid: boolean;
	qualityBps: number;
}
export interface ShadowCaseDiff {
	eventId: string;
	baseline: ShadowMetrics;
	candidate: ShadowMetrics | null;
	externalWrites: number | null;
	blockedWrites: number | null;
	receiptDigest: string | null;
}
export interface ShadowSummary {
	sampleCount: number;
	passRateBps: number;
	baselineP95Ms: number;
	candidateP95Ms: number;
	baselineCostMicros: number;
	candidateCostMicros: number;
	baselineTokens: number;
	candidateTokens: number;
	baselineJsonValidityBps: number;
	candidateJsonValidityBps: number;
	baselineQualityBps: number;
	candidateQualityBps: number;
	externalWrites: number;
	blockedWrites: number;
	promotionEligible: boolean;
}
export interface ShadowRun {
	id: string;
	workflowId: string;
	baselineRevision: string;
	candidateRevision: string;
	status:
		| 'running'
		| 'evaluated'
		| 'promotion_requested'
		| 'promotion_queued'
		| 'promoted'
		| 'rejected';
	version: number;
	completed: number;
	summary: ShadowSummary | null;
	promotionConfigured?: boolean;
	promotion?: {
		operationRef: string;
		promotionId: string | null;
		evidenceDigest: string;
		receiptStatus: 'queued' | 'applied' | null;
		currentActiveDigest: string | null;
	} | null;
}
const record = (v: unknown): v is Record<string, unknown> =>
	v !== null && typeof v === 'object' && !Array.isArray(v);
const integer = (v: unknown): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const id = (v: unknown): v is string => typeof v === 'string' && /^[a-zA-Z0-9_.:-]{1,160}$/.test(v);
function metrics(v: unknown): ShadowMetrics {
	if (
		!record(v) ||
		!integer(v.latencyMs) ||
		!integer(v.costMicros) ||
		!integer(v.tokens) ||
		typeof v.jsonValid !== 'boolean' ||
		!integer(v.qualityBps) ||
		v.qualityBps > 10000
	)
		throw Error('Invalid measured metrics.');
	return {
		latencyMs: v.latencyMs,
		costMicros: v.costMicros,
		tokens: v.tokens,
		jsonValid: v.jsonValid,
		qualityBps: v.qualityBps,
	};
}
const summaryFields = [
	'sampleCount',
	'passRateBps',
	'baselineP95Ms',
	'candidateP95Ms',
	'baselineCostMicros',
	'candidateCostMicros',
	'baselineTokens',
	'candidateTokens',
	'baselineJsonValidityBps',
	'candidateJsonValidityBps',
	'baselineQualityBps',
	'candidateQualityBps',
	'externalWrites',
	'blockedWrites',
] as const;
function summary(v: unknown): ShadowSummary {
	if (
		!record(v) ||
		!summaryFields.every((k) => integer(v[k])) ||
		v.sampleCount !== 1000 ||
		typeof v.promotionEligible !== 'boolean' ||
		(v.promotionEligible && v.externalWrites !== 0)
	)
		throw Error('Invalid evaluation summary.');
	return {
		...Object.fromEntries(summaryFields.map((k) => [k, v[k]])),
		promotionEligible: v.promotionEligible,
	} as unknown as ShadowSummary;
}
function parsePromotion(v: unknown): NonNullable<ShadowRun['promotion']> | null {
	if (v === null) return null;
	if (
		!record(v) ||
		typeof v.operationRef !== 'string' ||
		(v.promotionId !== null && !id(v.promotionId)) ||
		!digest(v.evidenceDigest)
	)
		throw Error('Invalid canonical promotion evidence.');
	const receipt = v.receipt;
	if (
		receipt !== null &&
		(!record(receipt) ||
			(receipt.status !== 'queued' && receipt.status !== 'applied') ||
			(receipt.status === 'applied' && !digest(receipt.receiptDigest)))
	)
		throw Error('Invalid canonical promotion receipt.');
	return {
		operationRef: v.operationRef,
		promotionId: v.promotionId,
		evidenceDigest: v.evidenceDigest,
		receiptStatus:
			record(receipt) && (receipt.status === 'queued' || receipt.status === 'applied')
				? receipt.status
				: null,
		currentActiveDigest:
			record(receipt) && digest(receipt.currentActiveDigest) ? receipt.currentActiveDigest : null,
	};
}
export function parseRun(v: unknown, workflowId: string, runId: string): ShadowRun {
	if (
		!record(v) ||
		v.id !== runId ||
		v.workflowId !== workflowId ||
		!digest(v.baselineRevision) ||
		!digest(v.candidateRevision) ||
		!integer(v.version) ||
		!integer(v.completed) ||
		v.completed > 1000 ||
		!(
			v.status === 'running' ||
			v.status === 'evaluated' ||
			v.status === 'promotion_requested' ||
			v.status === 'promotion_queued' ||
			v.status === 'promoted' ||
			v.status === 'rejected'
		)
	)
		throw Error('Invalid scoped shadow run.');
	const promotion = Object.hasOwn(v, 'promotion') ? parsePromotion(v.promotion) : undefined;
	if (
		(v.status === 'promotion_requested' &&
			(!promotion || promotion.promotionId !== null || promotion.receiptStatus !== null)) ||
		(v.status === 'promotion_queued' &&
			(!promotion || promotion.promotionId === null || promotion.receiptStatus !== 'queued')) ||
		(promotion?.receiptStatus === 'applied' && v.status !== 'promoted') ||
		(v.status === 'promoted' && promotion && promotion.receiptStatus !== 'applied')
	)
		throw Error('Canonical promotion lifecycle mismatch.');
	return {
		id: runId,
		workflowId,
		baselineRevision: v.baselineRevision,
		candidateRevision: v.candidateRevision,
		status: v.status,
		version: v.version,
		completed: v.completed,
		summary: v.summary === null ? null : summary(v.summary),
		...(typeof v.promotionConfigured === 'boolean'
			? { promotionConfigured: v.promotionConfigured }
			: {}),
		...(promotion !== undefined ? { promotion } : {}),
	};
}
export function parseCases(v: unknown): ShadowCaseDiff[] {
	if (!Array.isArray(v) || v.length > 100) throw Error('Invalid shadow case page.');
	return v.map((row: unknown) => {
		if (
			!record(row) ||
			typeof row.eventId !== 'string' ||
			row.eventId.length > 160 ||
			(row.externalWrites !== null && !integer(row.externalWrites)) ||
			(row.blockedWrites !== null && !integer(row.blockedWrites)) ||
			(row.receiptDigest !== null && !digest(row.receiptDigest))
		)
			throw Error('Invalid shadow case.');
		return {
			eventId: row.eventId,
			baseline: metrics(row.baseline),
			candidate: row.candidate === null ? null : metrics(row.candidate),
			externalWrites: row.externalWrites,
			blockedWrites: row.blockedWrites,
			receiptDigest: row.receiptDigest,
		};
	});
}
function endpoint(project: string, workflow: string, runId?: string, action?: string) {
	if (!id(project) || !id(workflow) || (runId !== undefined && !id(runId)))
		throw Error('Select valid project and workflow IDs.');
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw Error('Invalid app base path.');
	const path =
		base.pathname.replace(/\/?$/, '/') +
		'api/v2/nrj8n/shadow-mode-production-replay/' +
		encodeURIComponent(project) +
		'/' +
		encodeURIComponent(workflow) +
		'/runs';
	return new URL(
		path + (runId ? '/' + encodeURIComponent(runId) : '') + (action ? '/' + action : ''),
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
	if (!response.ok) throw Error('Shadow replay request failed: ' + response.status);
	const v: unknown = await response.json();
	if (!record(v) || !Object.hasOwn(v, 'data')) throw Error('Invalid shadow replay response.');
	return v.data;
}
const post = (input: unknown, key?: string): RequestInit => ({
	method: 'POST',
	headers: { 'Content-Type': 'application/json', ...(key ? { 'Idempotency-Key': key } : {}) },
	body: JSON.stringify(input),
});
export async function createRun(
	project: string,
	workflow: string,
	candidateRevision: string,
	passThresholdBps: number,
	key: string,
) {
	if (
		!digest(candidateRevision) ||
		!integer(passThresholdBps) ||
		passThresholdBps < 5000 ||
		passThresholdBps > 10000
	)
		throw Error('Enter a valid immutable candidate digest and threshold.');
	const v = await request(
		endpoint(project, workflow),
		post({ workflowId: workflow, candidateRevision, passThresholdBps }, key),
	);
	if (
		!record(v) ||
		!record(v.result) ||
		!id(v.result.id) ||
		v.result.cases !== 1000 ||
		!digest(v.result.snapshotDigest)
	)
		throw Error('Invalid capture result.');
	return v.result.id;
}
export async function readRun(project: string, workflow: string, runId: string) {
	return parseRun(await request(endpoint(project, workflow, runId)), workflow, runId);
}
export async function pageCases(project: string, workflow: string, runId: string, after = '') {
	const u = endpoint(project, workflow, runId, 'cases');
	u.searchParams.set('limit', '50');
	if (after) u.searchParams.set('after', after);
	return parseCases(await request(u));
}
export async function processBatch(project: string, workflow: string, runId: string) {
	const v = await request(endpoint(project, workflow, runId, 'process'), post({ limit: 20 }));
	if (!record(v) || !integer(v.processed) || !integer(v.unresolved))
		throw Error('Invalid replay progress.');
	return { processed: v.processed, unresolved: v.unresolved };
}
export async function finalize(project: string, workflow: string, runId: string) {
	await request(endpoint(project, workflow, runId, 'finalize'), post({}));
}
export async function reject(
	project: string,
	workflow: string,
	runId: string,
	version: number,
	key: string,
) {
	await request(
		endpoint(project, workflow, runId, 'decision'),
		post({ version, action: 'reject' }, key),
	);
}

export async function promote(
	project: string,
	workflow: string,
	runId: string,
	version: number,
	key: string,
) {
	const result = await request(
		endpoint(project, workflow, runId, 'decision'),
		post({ version, action: 'promote' }, key),
	);
	if (
		!record(result) ||
		!record(result.result) ||
		result.result.id !== runId ||
		result.result.status !== 'promotion_requested'
	)
		throw Error('Canonical promotion request not verified.');
}
export async function advancePromotionQueue(project: string) {
	if (!id(project)) throw Error('Invalid workspace.');
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw Error('Invalid app base path.');
	await request(
		new URL(
			base.pathname.replace(/\/?$/, '/') +
				'api/v2/nrj8n/shadow-mode-production-replay/workers/' +
				encodeURIComponent(project) +
				'/promotion',
			base.origin,
		),
		post({}),
	);
}
