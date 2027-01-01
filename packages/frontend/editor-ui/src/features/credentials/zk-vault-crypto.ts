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
