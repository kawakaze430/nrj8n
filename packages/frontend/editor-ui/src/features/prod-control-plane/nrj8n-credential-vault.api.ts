export interface VaultRecord {
	id: string;
	status: 'active' | 'revoked';
	version: number;
	revision: number;
	credentialName: string;
	provider: string;
	oauthScopes: string[];
	expiresAt: string;
}
export interface CreateVaultInput {
	credentialName: string;
	provider: string;
	secretValue: string;
	expiresInSeconds: number;
	oauthScopes: string[];
}
export type UpdateVaultInput =
	| { action: 'rotate'; version: number; newSecretValue: string; expiresInSeconds: number }
	| { action: 'revoke'; version: number };

const object = (value: unknown): value is Record<string, unknown> =>
	value !== null && typeof value === 'object' && !Array.isArray(value);
const uuid = (value: unknown): value is string =>
	typeof value === 'string' &&
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
const integer = (value: unknown, min: number, max: number): value is number =>
	typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
const bounded = (value: unknown, max: number): value is string =>
	typeof value === 'string' && value.length > 0 && value.length <= max;
const provider = (value: unknown): value is string =>
	typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9:_-]{0,119}$/.test(value);
const secret = (value: unknown): value is string =>
	bounded(value, 8192) && new TextEncoder().encode(value).length <= 8192;
const ttl = (value: unknown): value is number => integer(value, 60, 31536000);
const scopes = (value: unknown): value is string[] =>
	Array.isArray(value) &&
	value.length <= 100 &&
	value.every((item) => bounded(item, 256)) &&
	new Set(value).size === value.length;
function invalid(): never {
	throw new Error('Invalid credential vault response.');
}

export function parseVaultRecord(
	value: unknown,
	expectedId?: string,
	versioned = true,
): VaultRecord {
	if (!object(value)) return invalid();
	const allowed = [
		'id',
		'status',
		'version',
		'revision',
		'credentialName',
		'provider',
		'oauthScopes',
		'expiresAt',
	];
	if (versioned) {
		if (value.schemaVersion !== 1) return invalid();
		allowed.push('schemaVersion', 'deduplicated');
	}
	if (
		Object.keys(value).some((key) => !allowed.includes(key)) ||
		!uuid(value.id) ||
		(expectedId !== undefined && value.id !== expectedId) ||
		(value.status !== 'active' && value.status !== 'revoked') ||
		!integer(value.version, 1, 2147483647) ||
		value.revision !== value.version ||
		!bounded(value.credentialName, 200) ||
		!provider(value.provider) ||
		!scopes(value.oauthScopes) ||
		typeof value.expiresAt !== 'string' ||
		!Number.isFinite(Date.parse(value.expiresAt)) ||
		(value.deduplicated !== undefined && typeof value.deduplicated !== 'boolean')
	)
		return invalid();
	return {
		id: value.id,
		status: value.status,
		version: value.version,
		revision: value.version,
		credentialName: value.credentialName,
		provider: value.provider,
		oauthScopes: value.oauthScopes,
		expiresAt: value.expiresAt,
	};
}

function endpoint(project: string, id?: string, progress = false) {
	if (
		!/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(project) ||
		(id !== undefined && !uuid(id)) ||
		(progress && !id)
	) {
		throw new Error('Invalid workspace or credential.');
	}
	const base = new URL(window.BASE_PATH ?? '/', window.location.origin);
	if (base.origin !== window.location.origin) throw new Error('Invalid editor base path.');
	base.pathname =
		base.pathname.replace(/\/?$/, '/') +
		'api/v2/nrj8n/credential-vault-oauth-broker/' +
		encodeURIComponent(project) +
		'/vault' +
		(id ? '/' + encodeURIComponent(id) : '') +
		(progress ? '/progress' : '');
	base.search = '';
	base.hash = '';
	return base;
}
async function request(
	url: URL,
	method?: 'POST' | 'PATCH',
	data?: CreateVaultInput | UpdateVaultInput,
	key?: string,
): Promise<unknown> {
	if (method && !uuid(key)) throw new Error('Invalid operation key.');
	const response = await fetch(url, {
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'error',
		...(method
			? {
					method,
					headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key ?? '' },
					body: JSON.stringify({ schemaVersion: 1, credential: data }),
				}
			: {}),
	});
	if (!response.ok)
		throw new Error(
			'Credential vault request failed (' +
				response.status +
				'). Refresh current state before retrying.',
		);
	const value: unknown = await response.json();
	if (!object(value) || !Object.hasOwn(value, 'data')) return invalid();
	return value.data;
}
export async function listVault(project: string, offset = 0) {
	if (!integer(offset, 0, 9999999)) throw new Error('Invalid page.');
	const url = endpoint(project);
	url.searchParams.set('limit', '50');
	url.searchParams.set('offset', String(offset));
	const value = await request(url);
	if (
		!object(value) ||
		value.schemaVersion !== 1 ||
		!Array.isArray(value.items) ||
		value.items.length > 50
	)
		return invalid();
	const records = value.items.map((item: unknown) => parseVaultRecord(item, undefined, false));
	if (new Set(records.map((item) => item.id)).size !== records.length) return invalid();
	return records;
}
export async function readVault(project: string, id: string) {
	return parseVaultRecord(await request(endpoint(project, id)), id);
}
export async function createVault(project: string, input: CreateVaultInput, key: string) {
	if (
		!bounded(input.credentialName.trim(), 200) ||
		!provider(input.provider) ||
		!secret(input.secretValue) ||
		!ttl(input.expiresInSeconds) ||
		!scopes(input.oauthScopes)
	) {
		throw new Error('Invalid credential details.');
	}
	return parseVaultRecord(await request(endpoint(project), 'POST', input, key));
}
export async function changeVault(
	project: string,
	id: string,
	input: UpdateVaultInput,
	key: string,
) {
	if (
		!integer(input.version, 1, 2147483646) ||
		(input.action === 'rotate' && (!secret(input.newSecretValue) || !ttl(input.expiresInSeconds)))
	) {
		throw new Error('Invalid credential update.');
	}
	return parseVaultRecord(await request(endpoint(project, id), 'PATCH', input, key), id);
}
export const vaultProgress = (project: string, id: string) => endpoint(project, id, true).href;
