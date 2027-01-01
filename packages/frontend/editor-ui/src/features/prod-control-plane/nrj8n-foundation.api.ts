import { makeRestApiRequest, type IRestApiContext } from '@n8n/rest-api-client';

export interface Nrj8nUsageEntry {
	id: string;
	tenantId: string;
	featureId: string;
	action: string;
	latencyMs: number;
	createdAt: string;
}

function isUsageEntry(value: unknown, projectId: string): value is Nrj8nUsageEntry {
	if (typeof value !== 'object' || value === null) return false;
	const entry = value as Record<string, unknown>;
	return (
		typeof entry.id === 'string' &&
		entry.tenantId === projectId &&
		typeof entry.featureId === 'string' &&
		typeof entry.action === 'string' &&
		typeof entry.latencyMs === 'number' &&
		Number.isFinite(entry.latencyMs) &&
		typeof entry.createdAt === 'string' &&
		Number.isFinite(Date.parse(entry.createdAt))
	);
}

/** Native host session client. Never take credentials or tenant identity headers from the UI. */
export async function fetchNrj8nProjectUsage(
	context: IRestApiContext,
	projectId: string,
): Promise<Nrj8nUsageEntry[]> {
	const result = await makeRestApiRequest<unknown>(
		context,
		'GET',
		`/nrj8n/projects/${encodeURIComponent(projectId)}/usage`,
	);
	if (
		!result ||
		typeof result !== 'object' ||
		!('entries' in result) ||
		!Array.isArray(result.entries) ||
		!result.entries.every((entry) => isUsageEntry(entry, projectId))
	) {
		throw new Error('Invalid project usage response.');
	}
	return result.entries;
}
