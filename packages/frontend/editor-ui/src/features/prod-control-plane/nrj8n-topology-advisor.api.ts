const record = (v: unknown): v is Record<string, unknown> =>
	v !== null && typeof v === 'object' && !Array.isArray(v);
const Id = /^[a-f0-9-]{36}$/;
const Status = [
	'queued',
	'telemetry_verified',
	'candidate_registered',
	'shadow_queued',
	'shadow_rejected',
	'shadow_verified',
	'git_preview_queued',
	'preview_open',
	'rejected',
] as const;
export type TopologyStatus = (typeof Status)[number];
export interface TopologyUiScope {
	projectId: string;
	workflowId: string;
}
const integer = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const money = (v: unknown): v is string =>
	typeof v === 'string' && /^(0|[1-9][0-9]{0,30})$/.test(v);
const ratio = (v: unknown): v is number | null =>
	v === null || (typeof v === 'number' && Number.isSafeInteger(v));
export interface TopologyUiSummary {
	passes: boolean;
	sampleCount: number;
	costReductionBps: number | null;
	latencyReductionBps: number | null;
	baseP95: number;
	candidateP95: number;
	projectedBaselineMonthlyMicros: string;
	projectedCandidateMonthlyMicros: string;
	projectedMonthlySavingsMicros: string;
	nonParity: number;
	writes: number;
	blockedWrites: number;
	qualityRegressions: number;
	invalidJson: number;
	baselineFailures: number;
}
export interface TopologyUiProposal {
	id: string;
	status: TopologyStatus;
	version: number;
	summary: TopologyUiSummary | null;
	pullUrl: string | null;
	changes: string[];
	observedExecutions: number | null;
	hotspots: Array<{ nodeId: string; p95Ms: number; failures: number }>;
}
export interface TopologyUiSchedule {
	id: string;
	enabled: boolean;
	cadenceMinutes: number;
	version: number;
	nextDueAt: string;
}
function parseSummary(raw: unknown): TopologyUiSummary | null {
	if (raw === null) return null;
	if (
		!record(raw) ||
		typeof raw.passes !== 'boolean' ||
		raw.sampleCount !== 1000 ||
		!ratio(raw.costReductionBps) ||
		!ratio(raw.latencyReductionBps) ||
		!integer(raw.baseP95, 0, 3600000) ||
		!integer(raw.candidateP95, 0, 3600000) ||
		!money(raw.projectedBaselineMonthlyMicros) ||
		!money(raw.projectedCandidateMonthlyMicros) ||
		!money(raw.projectedMonthlySavingsMicros) ||
		![
			'nonParity',
			'writes',
			'blockedWrites',
			'qualityRegressions',
			'invalidJson',
			'baselineFailures',
		].every((k) => integer(raw[k], 0, 1000000000))
	)
		throw Error('Invalid measured replay summary.');
	return raw as unknown as TopologyUiSummary;
}
function githubUrl(raw: unknown) {
	if (raw === null) return null;
	if (!record(raw)) throw Error('Invalid Git preview.');
	if (raw.status === 'queued') return null;
	if (
		raw.status !== 'preview_open' ||
		typeof raw.pullUrl !== 'string' ||
		typeof raw.repository !== 'string' ||
		!integer(raw.pullNumber, 1, Number.MAX_SAFE_INTEGER)
	)
		throw Error('Invalid Git preview.');
	const url = new URL(raw.pullUrl);
	if (
		url.origin !== 'https://github.com' ||
		url.pathname !== '/' + raw.repository + '/pull/' + raw.pullNumber ||
		url.username ||
		url.password ||
		url.search ||
		url.hash
	)
		throw Error('Invalid native pull request URL.');
	return url.href;
}
export function parseTopologyProposal(raw: unknown, scope: TopologyUiScope): TopologyUiProposal {
	if (
		!record(raw) ||
		typeof raw.id !== 'string' ||
		!Id.test(raw.id) ||
		!Status.includes(raw.status as TopologyStatus) ||
		!integer(raw.version, 1, Number.MAX_SAFE_INTEGER) ||
		!record(raw.scope) ||
		raw.scope.tenantId !== scope.projectId ||
		raw.scope.workspaceId !== scope.projectId ||
		raw.scope.workflowId !== scope.workflowId
	)
		throw Error('Invalid scoped topology proposal.');
	const changes: string[] = [],
		hotspots: TopologyUiProposal['hotspots'] = [];
	let observedExecutions: number | null = null;
	if (raw.candidate !== null) {
		if (
			!record(raw.candidate) ||
			!Array.isArray(raw.candidate.changes) ||
			raw.candidate.changes.length > 100
		)
			throw Error('Invalid topology candidate.');
		for (const c of raw.candidate.changes) {
			if (
				!record(c) ||
				typeof c.kind !== 'string' ||
				![
					'parallelize_branches',
					'batch_requests',
					'prefix_cache',
					'llm_to_slm_downgrade',
				].includes(c.kind)
			)
				throw Error('Invalid topology change.');
			changes.push(
				c.kind.replaceAll('_', ' ') +
					(typeof c.nodeId === 'string'
						? ': ' + c.nodeId
						: typeof c.from === 'string' && typeof c.to === 'string'
							? ': ' + c.from + ' → ' + c.to
							: ''),
			);
		}
	}
	if (raw.telemetry !== null) {
		if (
			!record(raw.telemetry) ||
			!integer(raw.telemetry.observedExecutions, 1000, 1000000000) ||
			!Array.isArray(raw.telemetry.hotspots) ||
			raw.telemetry.hotspots.length > 100
		)
			throw Error('Invalid observed topology telemetry.');
		observedExecutions = raw.telemetry.observedExecutions;
		for (const h of raw.telemetry.hotspots) {
			if (
				!record(h) ||
				typeof h.nodeId !== 'string' ||
				!integer(h.p95Ms, 0, 3600000) ||
				!integer(h.failures, 0, 1000000000)
			)
				throw Error('Invalid trace hotspot.');
			hotspots.push({ nodeId: h.nodeId, p95Ms: h.p95Ms, failures: h.failures });
		}
	}
	const summary = parseSummary(raw.summary),
		pullUrl = githubUrl(raw.preview);
	if (pullUrl && !summary?.passes)
		throw Error('Git preview without passing native shadow evidence.');
	return {
		id: raw.id,
		status: raw.status as TopologyStatus,
		version: raw.version,
		summary,
		pullUrl,
		changes,
		observedExecutions,
		hotspots,
	};
}
function parseSchedules(raw: unknown): TopologyUiSchedule[] {
	if (
		!Array.isArray(raw) ||
		raw.length > 20 ||
		!raw.every(
			(r) =>
				record(r) &&
				typeof r.id === 'string' &&
				Id.test(r.id) &&
				typeof r.enabled === 'boolean' &&
				integer(r.cadenceMinutes, 60, 10080) &&
				integer(r.version, 1, Number.MAX_SAFE_INTEGER) &&
				typeof r.nextDueAt === 'string' &&
				Number.isFinite(Date.parse(r.nextDueAt)),
		)
	)
		throw Error('Invalid topology schedule evidence.');
	return raw as TopologyUiSchedule[];
}
async function request(
	scope: TopologyUiScope,
	suffix: string,
	signal: AbortSignal,
	body?: unknown,
) {
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin || !scope.projectId || !scope.workflowId)
		throw Error('Select native project and workflow.');
	const url = new URL(
		base.pathname.replace(/\/?$/, '/') +
			'api/v2/nrj8n/topology-advisor/' +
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
		redirect: 'error',
		signal,
		...(body === undefined
			? {}
			: { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
	});
	if (!response.ok)
		throw Error('Topology request refused or unavailable (' + response.status + ').');
	const raw: unknown = await response.json();
	if (!record(raw)) throw Error('Invalid topology API result.');
	return raw.data;
}
export async function loadTopologyUi(scope: TopologyUiScope, signal: AbortSignal) {
	const [raw, schedules] = await Promise.all([
		request(scope, '', signal),
		request(scope, '/schedules', signal),
	]);
	if (!Array.isArray(raw) || raw.length > 50) throw Error('Invalid topology proposal inventory.');
	return {
		proposals: raw.map((r) => parseTopologyProposal(r, scope)),
		schedules: parseSchedules(schedules),
	};
}
function parseMutation(raw: unknown) {
	if (
		!record(raw) ||
		!record(raw.result) ||
		typeof raw.result.id !== 'string' ||
		!Id.test(raw.result.id)
	)
		throw Error('Invalid topology operation receipt.');
	return raw.result;
}
export async function queueTopologyProposal(
	scope: TopologyUiScope,
	profileRef: string,
	key: string,
	signal: AbortSignal,
) {
	const r = parseMutation(
		await request(scope, '', signal, {
			idempotencyKey: key,
			input: { workspaceId: scope.projectId, workflowId: scope.workflowId, profileRef },
		}),
	);
	if (r.status !== 'queued') throw Error('Expected queued topology proposal.');
	return r.id;
}
export async function rejectTopologyProposal(
	scope: TopologyUiScope,
	id: string,
	version: number,
	key: string,
	signal: AbortSignal,
) {
	const r = parseMutation(
		await request(scope, '/' + encodeURIComponent(id), signal, {
			idempotencyKey: key,
			input: { version, action: 'reject' },
		}),
	);
	if (r.id !== id || r.status !== 'rejected') throw Error('Invalid local rejection receipt.');
}
export async function createTopologySchedule(
	scope: TopologyUiScope,
	profileRef: string,
	cadenceMinutes: number,
	key: string,
	signal: AbortSignal,
) {
	const r = parseMutation(
		await request(scope, '/schedules', signal, {
			idempotencyKey: key,
			input: {
				workspaceId: scope.projectId,
				workflowId: scope.workflowId,
				profileRef,
				cadenceMinutes,
			},
		}),
	);
	if (r.enabled !== true) throw Error('Invalid topology schedule receipt.');
}
export async function updateTopologySchedule(
	scope: TopologyUiScope,
	id: string,
	version: number,
	enabled: boolean,
	key: string,
	signal: AbortSignal,
) {
	const r = parseMutation(
		await request(scope, '/schedules/' + encodeURIComponent(id), signal, {
			idempotencyKey: key,
			input: { version, enabled },
		}),
	);
	if (r.id !== id || r.enabled !== enabled) throw Error('Invalid topology schedule state.');
}
export function formatProjectedUsd(micros: string) {
	if (!money(micros)) throw Error('Invalid measured money.');
	const value = BigInt(micros);
	return (
		'$' +
		(value / 1000000n).toLocaleString('en-US') +
		'.' +
		(value % 1000000n).toString().padStart(6, '0')
	);
}
