import type { SealedVaultCiphertext } from './zk-vault-crypto';

export interface VaultMetadata {
	schemaVersion: 1;
	vaultId: string;
	version: number;
	keyVersion: number;
	status: 'sealed' | 'revoked';
	ciphertextSha256: string;
	algorithm: 'aes-256-gcm';
}
export interface VaultRecord extends VaultMetadata, SealedVaultCiphertext {
	status: 'sealed';
}
const validId = (v: string) =>
	/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(v);
function object(v: unknown): Record<string, unknown> {
	if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('Invalid vault response.');
	return v as Record<string, unknown>;
}
export function decodeVaultMetadata(raw: unknown, id: string): VaultMetadata {
	const v = object(raw);
	if (
		v.schemaVersion !== 1 ||
		v.vaultId !== id ||
		!validId(id) ||
		!Number.isSafeInteger(v.version) ||
		Number(v.version) < 1 ||
		!Number.isSafeInteger(v.keyVersion) ||
		Number(v.keyVersion) < 1 ||
		(v.status !== 'sealed' && v.status !== 'revoked') ||
		v.algorithm !== 'aes-256-gcm' ||
		typeof v.ciphertextSha256 !== 'string' ||
		!/^[a-f0-9]{64}$/.test(v.ciphertextSha256)
	)
		throw new Error('Invalid vault response.');
	return {
		schemaVersion: 1,
		vaultId: id,
		version: Number(v.version),
		keyVersion: Number(v.keyVersion),
		status: v.status,
		ciphertextSha256: v.ciphertextSha256,
		algorithm: v.algorithm,
	};
}
export function decodeVaultRecord(raw: unknown, id: string): VaultRecord {
	const v = object(raw),
		meta = decodeVaultMetadata(v, id);
	if (
		meta.status !== 'sealed' ||
		typeof v.nonceHex !== 'string' ||
		!/^[a-f0-9]{24}$/.test(v.nonceHex) ||
		typeof v.ciphertextHex !== 'string' ||
		v.ciphertextHex.length < 34 ||
		v.ciphertextHex.length > 16416 ||
		!/^(?:[a-f0-9]{2})+$/.test(v.ciphertextHex)
	)
		throw new Error('Invalid sealed vault response.');
	return { ...meta, status: 'sealed', nonceHex: v.nonceHex, ciphertextHex: v.ciphertextHex };
}
export class SealedVaultClient {
	constructor(
		private readonly transport: typeof fetch = async (input, init) => await fetch(input, init),
	) {}
	private endpoint(project: string, id?: string) {
		if (
			!/^[A-Za-z0-9_.:-]{1,160}$/.test(project) ||
			project === '.' ||
			project === '..' ||
			(id !== undefined && !validId(id))
		)
			throw new Error('Invalid project or vault identifier.');
		return (
			'/api/v2/nrj8n/r08-zero-knowledge-e2ee-sensitive-vault-mode/' +
			encodeURIComponent(project) +
			(id ? '/' + encodeURIComponent(id) : '')
		);
	}
	private async request(
		path: string,
		method: 'GET' | 'POST' | 'PATCH',
		payload: unknown,
		key: string | undefined,
		signal: AbortSignal,
	) {
		const response = await this.transport(path, {
			method,
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			headers: {
				accept: 'application/json',
				...(method !== 'GET' ? { 'content-type': 'application/json' } : {}),
				...(key ? { 'idempotency-key': key } : {}),
			},
			...(method === 'GET' ? {} : { body: JSON.stringify(payload) }),
			signal,
		});
		if (!response.ok) throw new Error('Vault request failed (HTTP ' + response.status + ').');
		const text = await response.text();
		if (text.length > 20000) throw new Error('Invalid vault response.');
		return object(JSON.parse(text)).data;
	}
	async read(project: string, id: string, signal: AbortSignal) {
		return decodeVaultRecord(
			await this.request(this.endpoint(project, id), 'GET', undefined, undefined, signal),
			id,
		);
	}
	async create(
		project: string,
		id: string,
		sealed: SealedVaultCiphertext,
		key: string,
		signal: AbortSignal,
	) {
		// Construct explicitly; even an untyped caller cannot add plaintext/key fields.
		const body = {
			schemaVersion: 1,
			sealed: {
				vaultId: id,
				algorithm: sealed.algorithm,
				keyVersion: sealed.keyVersion,
				nonceHex: sealed.nonceHex,
				ciphertextHex: sealed.ciphertextHex,
			},
		};
		return decodeVaultMetadata(
			await this.request(this.endpoint(project), 'POST', body, key, signal),
			id,
		);
	}
	async update(
		project: string,
		id: string,
		version: number,
		sealed: SealedVaultCiphertext,
		key: string,
		signal: AbortSignal,
	) {
		const body = {
			schemaVersion: 1,
			sealed: {
				version,
				algorithm: sealed.algorithm,
				keyVersion: sealed.keyVersion,
				nonceHex: sealed.nonceHex,
				ciphertextHex: sealed.ciphertextHex,
			},
		};
		return decodeVaultMetadata(
			await this.request(this.endpoint(project, id), 'PATCH', body, key, signal),
			id,
		);
	}
	async revoke(project: string, id: string, version: number, key: string, signal: AbortSignal) {
		return decodeVaultMetadata(
			await this.request(
				this.endpoint(project, id) + '/revoke',
				'POST',
				{ schemaVersion: 1, version },
				key,
				signal,
			),
			id,
		);
	}
}
