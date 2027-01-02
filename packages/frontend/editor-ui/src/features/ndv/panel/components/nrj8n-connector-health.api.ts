export const CONNECTOR_NODE_TYPES: Readonly<Record<string, string>> = {
	salesforce: 'salesforce',
	hubspot: 'hubspot',
	stripe: 'stripe',
	slack: 'slack',
	github: 'github',
	linear: 'linear',
	jira: 'jira',
	postgres: 'postgres',
	snowflake: 'snowflake',
	googlesheets: 'google-sheets',
	gmail: 'gmail',
	googledrive: 'google-drive',
	microsoftteams: 'microsoft-teams',
	microsoftoutlook: 'microsoft-outlook',
	notion: 'notion',
	airtable: 'airtable',
	trello: 'trello',
	asana: 'asana',
	shopify: 'shopify',
	mysql: 'mysql',
	redis: 'redis',
};
const states = [
	'unavailable',
	'degraded',
	'rate-limited',
	'observed-healthy',
	'deprecated-to-mcp',
] as const;
export type ConnectorHealthState = (typeof states)[number];
export interface ConnectorHealthSnapshot {
	connectorId: string;
	connectionRef: string;
	health: ConnectorHealthState;
	passRate: number | null;
	observedAtMs: number | null;
	rateLimit: { remaining: number; limit: number; resetAtMs: number } | null;
}
const record = (v: unknown): v is Record<string, unknown> =>
	v !== null && typeof v === 'object' && !Array.isArray(v);
const finite = (v: unknown, min: number, max: number): v is number =>
	typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max;
export function knownConnector(nodeType: string | undefined) {
	const prefix = 'n8n-nodes-base.';
	if (!nodeType?.startsWith(prefix)) return undefined;
	const name = nodeType
		.slice(prefix.length)
		.toLowerCase()
		.replace(/trigger$/, '');
	return Object.hasOwn(CONNECTOR_NODE_TYPES, name) ? CONNECTOR_NODE_TYPES[name] : undefined;
}
export function parseConnectorHealth(
	raw: unknown,
	connectorId: string,
	connectionRef: string,
): ConnectorHealthSnapshot {
	if (
		!record(raw) ||
		raw.connectorId !== connectorId ||
		raw.connectionRef !== connectionRef ||
		typeof raw.health !== 'string' ||
		!states.includes(raw.health as ConnectorHealthState) ||
		!(raw.passRate === null || finite(raw.passRate, 0, 1)) ||
		!(raw.observedAtMs === null || finite(raw.observedAtMs, 1, Number.MAX_SAFE_INTEGER))
	)
		throw Error('Invalid scoped connector evidence.');
	let rateLimit: ConnectorHealthSnapshot['rateLimit'] = null;
	if (raw.rateLimit !== null) {
		if (
			!record(raw.rateLimit) ||
			!finite(raw.rateLimit.limit, 1, 10000000) ||
			!finite(raw.rateLimit.remaining, 0, raw.rateLimit.limit) ||
			!Number.isSafeInteger(raw.rateLimit.remaining) ||
			!Number.isSafeInteger(raw.rateLimit.limit) ||
			!finite(raw.rateLimit.resetAtMs, 1, Number.MAX_SAFE_INTEGER)
		)
			throw Error('Invalid upstream rate evidence.');
		rateLimit = {
			remaining: raw.rateLimit.remaining,
			limit: raw.rateLimit.limit,
			resetAtMs: raw.rateLimit.resetAtMs,
		};
	}
	return {
		connectorId,
		connectionRef,
		health: raw.health as ConnectorHealthState,
		passRate: raw.passRate,
		observedAtMs: raw.observedAtMs,
		rateLimit,
	};
}
export async function fetchConnectorHealth(
	projectId: string,
	connectorId: string,
	credentialId: string,
	signal: AbortSignal,
) {
	if (!projectId || !credentialId || !Object.values(CONNECTOR_NODE_TYPES).includes(connectorId))
		throw Error('Native connection selection required.');
	const connectionRef = connectorId + ':' + credentialId,
		base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw Error('Invalid native base path.');
	const url = new URL(
		base.pathname.replace(/\/?$/, '/') +
			'api/v2/nrj8n/tier1-certified-connector-matrix/' +
			encodeURIComponent(projectId) +
			'/' +
			encodeURIComponent(connectionRef),
		base.origin,
	);
	const result = await fetch(url, { credentials: 'same-origin', cache: 'no-store', signal });
	if (!result.ok) throw Error('Connector evidence unavailable.');
	const body: unknown = await result.json();
	if (!record(body)) throw Error('Invalid connector response.');
	return parseConnectorHealth(body.data, connectorId, connectionRef);
}
