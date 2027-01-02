import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalNrj8nJson } from '../../prod-batch-1/db/nrj8n-mutation';
export const PROPOSED_TIER1_MATRIX = [
	{ id: 'salesforce', kind: 'native', nodeRef: 'Salesforce' },
	{ id: 'hubspot', kind: 'native', nodeRef: 'Hubspot' },
	{ id: 'stripe', kind: 'native', nodeRef: 'Stripe' },
	{ id: 'slack', kind: 'native', nodeRef: 'Slack' },
	{ id: 'github', kind: 'native', nodeRef: 'Github' },
	{ id: 'linear', kind: 'native', nodeRef: 'Linear' },
	{ id: 'jira', kind: 'native', nodeRef: 'Jira' },
	{ id: 'postgres', kind: 'native', nodeRef: 'Postgres' },
	{ id: 'snowflake', kind: 'native', nodeRef: 'Snowflake' },
	{ id: 'netsuite', kind: 'external-contract', nodeRef: null },
	{ id: 'google-sheets', kind: 'native', nodeRef: 'Google/Sheet' },
	{ id: 'gmail', kind: 'native', nodeRef: 'Google/Gmail' },
	{ id: 'google-drive', kind: 'native', nodeRef: 'Google/Drive' },
	{ id: 'microsoft-teams', kind: 'native', nodeRef: 'Microsoft/Teams' },
	{ id: 'microsoft-outlook', kind: 'native', nodeRef: 'Microsoft/Outlook' },
	{ id: 'notion', kind: 'native', nodeRef: 'Notion' },
	{ id: 'airtable', kind: 'native', nodeRef: 'Airtable' },
	{ id: 'trello', kind: 'native', nodeRef: 'Trello' },
	{ id: 'asana', kind: 'native', nodeRef: 'Asana' },
	{ id: 'shopify', kind: 'native', nodeRef: 'Shopify' },
	{ id: 'mysql', kind: 'native', nodeRef: 'MySql' },
	{ id: 'redis', kind: 'native', nodeRef: 'Redis' },
	{ id: 'meridian-internal', kind: 'internal-contract', nodeRef: null },
	{ id: 'signet-internal', kind: 'internal-contract', nodeRef: null },
	{ id: 'kestrel-internal', kind: 'internal-contract', nodeRef: null },
	{ id: 'sonora-internal', kind: 'internal-contract', nodeRef: null },
	{ id: 'atelier-internal', kind: 'internal-contract', nodeRef: null },
	{ id: 'strata-internal', kind: 'internal-contract', nodeRef: null },
	{ id: 'vitatalent-internal', kind: 'internal-contract', nodeRef: null },
	{ id: 'aether-internal', kind: 'internal-contract', nodeRef: null },
] as const;
export type Tier1Id = (typeof PROPOSED_TIER1_MATRIX)[number]['id'];
export interface ConnectorContract {
	tenantId: string;
	workspaceId: string;
	connectionRef: string;
	connectorId: Tier1Id;
	apiVersion: string;
	contractRevision: string;
	suiteDigest: string;
	caseIds: string[];
	credentialRef: string;
	keyScope: string;
}
export interface ConnectorObservation {
	contractDigest: string;
	tenantId: string;
	workspaceId: string;
	connectionRef: string;
	connectorId: Tier1Id;
	suiteDigest: string;
	caseResults: Array<{
		caseId: string;
		outcome: 'pass' | 'fail' | 'unavailable';
		latencyMs: number | null;
	}>;
	rateLimit: { windowId: string; limit: number; remaining: number; resetAtMs: number } | null;
	observedAtMs: number;
	runId: string;
	keyId: string;
}
export class ConnectorProtocolError extends Error {}
const ref = (v: unknown): v is string =>
	typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,160}$/.test(v);
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const exact = (v: unknown, k: string) =>
	!!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === k;
const n = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
export const connectorDigest = (v: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(v), 'utf8').digest('hex');
export function validateConnectorContract(c: ConnectorContract) {
	if (
		!exact(
			c,
			'apiVersion,caseIds,connectionRef,connectorId,contractRevision,credentialRef,keyScope,suiteDigest,tenantId,workspaceId',
		) ||
		![
			c.tenantId,
			c.workspaceId,
			c.connectionRef,
			c.apiVersion,
			c.contractRevision,
			c.credentialRef,
			c.keyScope,
		].every(ref) ||
		!PROPOSED_TIER1_MATRIX.some((x) => x.id === c.connectorId) ||
		!digest(c.suiteDigest) ||
		!Array.isArray(c.caseIds) ||
		c.caseIds.length < 3 ||
		c.caseIds.length > 100 ||
		!c.caseIds.every(ref) ||
		new Set(c.caseIds).size !== c.caseIds.length
	)
		throw new ConnectorProtocolError('Invalid native Tier-1 contract binding.');
	return c;
}
export function signConnectorObservation(o: ConnectorObservation, k: KeyObject) {
	if (k.type !== 'private' || k.asymmetricKeyType !== 'ed25519')
		throw new ConnectorProtocolError('Trusted connector signer required.');
	return sign(null, Buffer.from(canonicalNrj8nJson(['f49-nightly-contract-v1', o])), k).toString(
		'hex',
	);
}
function verifyCaseInventory(o: ConnectorObservation, c: ConnectorContract) {
	if (
		!Array.isArray(o.caseResults) ||
		o.caseResults.length !== c.caseIds.length ||
		new Set(o.caseResults.map((x) => x.caseId)).size !== c.caseIds.length ||
		o.caseResults.some(
			(x) =>
				!exact(x, 'caseId,latencyMs,outcome') ||
				!c.caseIds.includes(x.caseId) ||
				!['pass', 'fail', 'unavailable'].includes(x.outcome) ||
				!(x.outcome === 'unavailable'
					? x.latencyMs === null
					: typeof x.latencyMs === 'number' &&
						Number.isFinite(x.latencyMs) &&
						x.latencyMs >= 0 &&
						x.latencyMs <= 60000),
		)
	)
		throw new ConnectorProtocolError('Invalid exact signed connector suite results.');
}
export function verifyConnectorObservation(
	o: ConnectorObservation,
	c: ConnectorContract,
	now: number,
	sig: string,
	k: KeyObject,
) {
	validateConnectorContract(c);
	if (
		!exact(
			o,
			'caseResults,connectionRef,connectorId,contractDigest,keyId,observedAtMs,rateLimit,runId,suiteDigest,tenantId,workspaceId',
		) ||
		o.contractDigest !== connectorDigest(c) ||
		o.tenantId !== c.tenantId ||
		o.workspaceId !== c.workspaceId ||
		o.connectionRef !== c.connectionRef ||
		o.connectorId !== c.connectorId ||
		o.suiteDigest !== c.suiteDigest ||
		!ref(o.runId) ||
		!ref(o.keyId) ||
		!n(now, 1, Number.MAX_SAFE_INTEGER) ||
		!n(o.observedAtMs, 1, Number.MAX_SAFE_INTEGER) ||
		o.observedAtMs > now + 5000 ||
		now - o.observedAtMs > 86400000
	)
		throw new ConnectorProtocolError('Invalid exact signed connector suite results.');
	verifyCaseInventory(o, c);
	if (
		o.rateLimit !== null &&
		(!exact(o.rateLimit, 'limit,remaining,resetAtMs,windowId') ||
			!ref(o.rateLimit.windowId) ||
			!n(o.rateLimit.limit, 1, 10000000) ||
			!n(o.rateLimit.remaining, 0, o.rateLimit.limit) ||
			!n(o.rateLimit.resetAtMs, o.observedAtMs + 1, o.observedAtMs + 86400000))
	)
		throw new ConnectorProtocolError('Invalid upstream rate window evidence.');
	if (
		!/^[a-f0-9]{128}$/.test(sig) ||
		k.type !== 'public' ||
		k.asymmetricKeyType !== 'ed25519' ||
		!verify(
			null,
			Buffer.from(canonicalNrj8nJson(['f49-nightly-contract-v1', o])),
			k,
			Buffer.from(sig, 'hex'),
		)
	)
		throw new ConnectorProtocolError('Connector observation signature invalid.');
	return o;
}
export function summarizeConnector(o: ConnectorObservation, now: number) {
	const passed = o.caseResults.filter((x) => x.outcome === 'pass').length,
		failed = o.caseResults.filter((x) => x.outcome === 'fail').length,
		unavailable = o.caseResults.length - passed - failed,
		latency = o.caseResults
			.flatMap((x) => (x.latencyMs === null ? [] : [x.latencyMs]))
			.sort((a, b) => a - b);
	const fresh = now >= o.observedAtMs - 5000 && now - o.observedAtMs <= 86400000,
		rateCurrent = o.rateLimit !== null && o.rateLimit.resetAtMs > now;
	return {
		passed,
		failed,
		unavailable,
		total: o.caseResults.length,
		passRate: passed / o.caseResults.length,
		p95Ms: latency.length ? latency[Math.ceil(latency.length * 0.95) - 1] : null,
		observedAtMs: o.observedAtMs,
		health:
			!fresh || unavailable > 0
				? ('unavailable' as const)
				: failed > 0
					? ('degraded' as const)
					: rateCurrent && o.rateLimit?.remaining === 0
						? ('rate-limited' as const)
						: ('observed-healthy' as const),
		rateLimit: rateCurrent ? o.rateLimit : null,
		nightlyTargetMet: fresh && unavailable === 0 && passed / o.caseResults.length >= 0.999,
	};
}
export function aggregateNightly(
	expected: readonly Tier1Id[],
	observations: readonly ConnectorObservation[],
	now: number,
) {
	if (
		!expected.length ||
		new Set(expected).size !== expected.length ||
		new Set(observations.map((o) => o.connectorId)).size !== observations.length ||
		new Set(observations.map((o) => o.runId)).size > 1 ||
		observations.some((o) => !expected.includes(o.connectorId))
	)
		throw new ConnectorProtocolError('Ambiguous nightly cohort.');
	const summaries = observations.map((o) => summarizeConnector(o, now)),
		missing = expected.filter(
			(id) =>
				!observations.some(
					(o) =>
						o.connectorId === id &&
						now - o.observedAtMs <= 86400000 &&
						now >= o.observedAtMs - 5000,
				),
		),
		total = summaries.reduce((a, s) => a + s.total, 0),
		passed = summaries.reduce((a, s) => a + s.passed, 0),
		unavailable = summaries.reduce((a, s) => a + s.unavailable, 0);
	return {
		expected: expected.length,
		observed: expected.length - missing.length,
		missing,
		passed,
		total,
		unavailable,
		passRate: total ? passed / total : null,
		nightlyTargetMet:
			missing.length === 0 && unavailable === 0 && total > 0 && passed / total >= 0.999,
	};
}
/** A fresh signed upstream observation may reduce the local remaining budget,
 * never restore locally spent capacity in the same rate window. */
export function reconcileRateWindow(
	previous: { windowId: string; remaining: number; resetAtMs: number } | null,
	observed: NonNullable<ConnectorObservation['rateLimit']>,
	now: number,
) {
	if (!n(now, 1, Number.MAX_SAFE_INTEGER) || observed.resetAtMs <= now)
		throw new ConnectorProtocolError('Expired upstream rate window.');
	if (!previous) return { ...observed };
	if (previous.windowId === observed.windowId) {
		if (previous.resetAtMs !== observed.resetAtMs)
			throw new ConnectorProtocolError('Conflicting same rate window reset.');
		return { ...observed, remaining: Math.min(previous.remaining, observed.remaining) };
	}
	if (previous.resetAtMs > now || observed.resetAtMs <= previous.resetAtMs)
		throw new ConnectorProtocolError('Upstream rate window cannot replenish before trusted reset.');
	return { ...observed };
}
