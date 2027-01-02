/** Client-side sealed vault cryptography. The key never belongs in an API
 * request. Key storage/recovery is supplied by the user-controlled R08 client. */
export interface VaultCipherScope {
	tenantId: string;
	vaultId: string;
	keyVersion: number;
	version: number;
}
export interface SealedVaultCiphertext {
	algorithm: 'aes-256-gcm';
	keyVersion: number;
	nonceHex: string;
	ciphertextHex: string;
}

function aad(scope: VaultCipherScope): Uint8Array<ArrayBuffer> {
	if (
		!scope.tenantId.trim() ||
		!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(scope.vaultId) ||
		!Number.isSafeInteger(scope.keyVersion) ||
		scope.keyVersion < 1 ||
		!Number.isSafeInteger(scope.version) ||
		scope.version < 1
	)
		throw new Error('Invalid vault scope.');
	return new TextEncoder().encode(
		JSON.stringify([
			'nrj8n-vault-v1',
			scope.tenantId,
			scope.vaultId,
			scope.keyVersion,
			scope.version,
		]),
	);
}
function hex(bytes: Uint8Array): string {
	return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
function unhex(value: string): Uint8Array<ArrayBuffer> {
	if (!/^(?:[a-f0-9]{2})+$/.test(value)) throw new Error('Invalid ciphertext encoding.');
	const bytes = new Uint8Array(value.length / 2);
	for (let i = 0; i < bytes.length; i++)
		bytes[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
	return bytes;
}
function checkKey(key: CryptoKey) {
	if (
		key.type !== 'secret' ||
		key.extractable ||
		key.algorithm.name !== 'AES-GCM' ||
		(key.algorithm as AesKeyAlgorithm).length !== 256
	) {
		throw new Error('A user-held AES-256-GCM key is required.');
	}
}

export async function generateVaultKey(): Promise<CryptoKey> {
	return await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
		'encrypt',
		'decrypt',
	]);
}
export async function sealVaultSecret(
	key: CryptoKey,
	scope: VaultCipherScope,
	secret: string,
): Promise<SealedVaultCiphertext> {
	checkKey(key);
	const bytes = new TextEncoder().encode(secret);
	if (bytes.length < 1 || bytes.length > 8192)
		throw new Error('Vault plaintext size is outside limits.');
	const nonce = crypto.getRandomValues(new Uint8Array(12));
	try {
		const ciphertext = await crypto.subtle.encrypt(
			{ name: 'AES-GCM', iv: nonce, additionalData: aad(scope), tagLength: 128 },
			key,
			bytes,
		);
		return {
			algorithm: 'aes-256-gcm',
			keyVersion: scope.keyVersion,
			nonceHex: hex(nonce),
			ciphertextHex: hex(new Uint8Array(ciphertext)),
		};
	} finally {
		bytes.fill(0);
	}
}
export async function openVaultSecret(
	key: CryptoKey,
	scope: VaultCipherScope,
	input: SealedVaultCiphertext,
): Promise<string> {
	checkKey(key);
	if (
		input.algorithm !== 'aes-256-gcm' ||
		input.keyVersion !== scope.keyVersion ||
		input.nonceHex.length !== 24 ||
		input.ciphertextHex.length < 34 ||
		input.ciphertextHex.length > 16416
	) {
		throw new Error('Invalid sealed vault envelope.');
	}
	const plaintext = new Uint8Array(
		await crypto.subtle.decrypt(
			{ name: 'AES-GCM', iv: unhex(input.nonceHex), additionalData: aad(scope), tagLength: 128 },
			key,
			unhex(input.ciphertextHex),
		),
	);
	try {
		return new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
	} finally {
		plaintext.fill(0);
	}
}

export interface VaultRecoveryScope {
	tenantId: string;
	vaultId: string;
	keyVersion: number;
}
export interface VaultRecoveryPackage extends VaultRecoveryScope {
	schemaVersion: 1;
	kdf: 'pbkdf2-sha256';
	iterations: 600000;
	saltHex: string;
	nonceHex: string;
	wrappedKeyHex: string;
}
const recoveryIterations = 600000 as const;
function recoveryScope(scope: VaultRecoveryScope) {
	if (
		typeof scope.tenantId !== 'string' ||
		scope.tenantId.length > 160 ||
		!scope.tenantId.trim() ||
		!/^[-a-zA-Z0-9_.:/]+$/.test(scope.tenantId) ||
		typeof scope.vaultId !== 'string' ||
		!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(scope.vaultId) ||
		!Number.isSafeInteger(scope.keyVersion) ||
		scope.keyVersion < 1 ||
		scope.keyVersion > 2147483646
	)
		throw new Error('Invalid recovery scope.');
	return { tenantId: scope.tenantId, vaultId: scope.vaultId, keyVersion: scope.keyVersion };
}
function recoveryAad(scope: VaultRecoveryScope, saltHex: string) {
	const s = recoveryScope(scope);
	return new TextEncoder().encode(
		JSON.stringify([
			'nrj8n-vault-recovery-v1',
			s.tenantId,
			s.vaultId,
			s.keyVersion,
			'pbkdf2-sha256',
			recoveryIterations,
			saltHex,
		]),
	);
}
async function recoveryWrappingKey(passphrase: string, salt: Uint8Array<ArrayBuffer>) {
	if (typeof passphrase !== 'string' || passphrase.trim().length < 16 || passphrase.length > 256)
		throw new Error('Use a long, unique recovery passphrase (at least 16 characters).');
	const bytes = new TextEncoder().encode(passphrase);
	try {
		const material = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
		return await crypto.subtle.deriveKey(
			{ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: recoveryIterations },
			material,
			{ name: 'AES-GCM', length: 256 },
			false,
			['encrypt', 'decrypt'],
		);
	} finally {
		bytes.fill(0);
	}
}
export function parseVaultRecoveryPackage(value: unknown): VaultRecoveryPackage {
	if (
		!value ||
		typeof value !== 'object' ||
		Array.isArray(value) ||
		Object.keys(value).sort().join(',') !==
			'iterations,kdf,keyVersion,nonceHex,saltHex,schemaVersion,tenantId,vaultId,wrappedKeyHex'
	)
		throw new Error('Invalid recovery file.');
	const v = value as VaultRecoveryPackage;
	recoveryScope(v);
	if (
		v.schemaVersion !== 1 ||
		v.kdf !== 'pbkdf2-sha256' ||
		v.iterations !== recoveryIterations ||
		typeof v.saltHex !== 'string' ||
		!/^[a-f0-9]{64}$/.test(v.saltHex) ||
		typeof v.nonceHex !== 'string' ||
		!/^[a-f0-9]{24}$/.test(v.nonceHex) ||
		typeof v.wrappedKeyHex !== 'string' ||
		!/^[a-f0-9]{96}$/.test(v.wrappedKeyHex)
	)
		throw new Error('Invalid recovery file.');
	return { ...v };
}
/** Random key material exists only transiently in browser memory. The portable
 * recovery package holds encrypted key bytes, not plaintext, and is never uploaded. */
export async function generateRecoverableVaultKey(
	scope: VaultRecoveryScope,
	passphrase: string,
): Promise<{ key: CryptoKey; recovery: VaultRecoveryPackage }> {
	const s = recoveryScope(scope),
		salt = crypto.getRandomValues(new Uint8Array(32)),
		nonce = crypto.getRandomValues(new Uint8Array(12));
	const saltHex = hex(salt),
		wrapping = await recoveryWrappingKey(passphrase, salt);
	const raw = crypto.getRandomValues(new Uint8Array(32));
	try {
		const wrapped = await crypto.subtle.encrypt(
			{ name: 'AES-GCM', iv: nonce, additionalData: recoveryAad(s, saltHex), tagLength: 128 },
			wrapping,
			raw,
		);
		const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, [
			'encrypt',
			'decrypt',
		]);
		return {
			key,
			recovery: {
				...s,
				schemaVersion: 1,
				kdf: 'pbkdf2-sha256',
				iterations: recoveryIterations,
				saltHex,
				nonceHex: hex(nonce),
				wrappedKeyHex: hex(new Uint8Array(wrapped)),
			},
		};
	} finally {
		raw.fill(0);
	}
}
export async function recoverVaultKey(
	scope: VaultRecoveryScope,
	value: unknown,
	passphrase: string,
): Promise<CryptoKey> {
	const s = recoveryScope(scope),
		v = parseVaultRecoveryPackage(value);
	if (v.tenantId !== s.tenantId || v.vaultId !== s.vaultId || v.keyVersion !== s.keyVersion)
		throw new Error('Recovery file belongs to a different vault or key generation.');
	const wrapping = await recoveryWrappingKey(passphrase, unhex(v.saltHex));
	let raw: Uint8Array<ArrayBuffer> | undefined;
	try {
		raw = new Uint8Array(
			await crypto.subtle.decrypt(
				{
					name: 'AES-GCM',
					iv: unhex(v.nonceHex),
					additionalData: recoveryAad(s, v.saltHex),
					tagLength: 128,
				},
				wrapping,
				unhex(v.wrappedKeyHex),
			),
		);
		if (raw.byteLength !== 32) throw new Error('Invalid key size.');
		return await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, [
			'encrypt',
			'decrypt',
		]);
	} catch {
		throw new Error('Recovery file or passphrase could not be authenticated.');
	} finally {
		raw?.fill(0);
	}
}
