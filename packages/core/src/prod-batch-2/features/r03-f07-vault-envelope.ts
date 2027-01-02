import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';

export interface CredentialBinding {
	tenantId: string;
	credentialId: string;
	provider: string;
	revision: number;
}
export interface VaultKey {
	id: string;
	key: Buffer;
}
export interface SealedBytes {
	iv: string;
	tag: string;
	ciphertext: string;
}
export interface ExternalWrappedKey {
	kind: 'aws-kms-v1';
	ciphertext: string;
}
export interface VaultEnvelope {
	algorithm: 'AES-256-GCM';
	keyId: string;
	data: SealedBytes;
	wrappedKey: SealedBytes | ExternalWrappedKey;
}
export interface LocalVaultEnvelope extends VaultEnvelope {
	wrappedKey: SealedBytes;
}
/** Non-exportable KEK provider: only a random DEK is sent for wrapping. */
export interface VaultDekWrapper {
	readonly keyId: string;
	wrap(binding: CredentialBinding, dek: Buffer): Promise<string>;
	unwrap(binding: CredentialBinding, ciphertext: string): Promise<Buffer>;
}

function validateBinding(binding: CredentialBinding) {
	for (const field of [binding.tenantId, binding.credentialId, binding.provider]) {
		if (
			typeof field !== 'string' ||
			!field ||
			Buffer.byteLength(field) > 255 ||
			field.includes('\0')
		)
			throw new Error('Invalid vault binding.');
	}
	if (!Number.isSafeInteger(binding.revision) || binding.revision < 1)
		throw new Error('Invalid credential revision.');
}
function validateKey(key: VaultKey) {
	if (!/^[a-zA-Z0-9:_-]{1,128}$/.test(key.id) || !Buffer.isBuffer(key.key) || key.key.length !== 32)
		throw new Error('Invalid vault key.');
}
function aad(binding: CredentialBinding, keyId: string, purpose: 'credential' | 'dek') {
	validateBinding(binding);
	return Buffer.from(
		JSON.stringify([
			'nrj8n-vault-v1',
			binding.tenantId,
			binding.credentialId,
			binding.provider,
			binding.revision,
			keyId,
			purpose,
		]),
		'utf8',
	);
}
function decode(hex: string, min: number, max: number) {
	if (
		typeof hex !== 'string' ||
		hex.length % 2 !== 0 ||
		hex.length < min * 2 ||
		hex.length > max * 2 ||
		!/^[a-f0-9]+$/.test(hex)
	)
		throw new Error('Invalid vault envelope.');
	return Buffer.from(hex, 'hex');
}
function seal(bytes: Buffer, key: Buffer, associated: Buffer): SealedBytes {
	const iv = randomBytes(12),
		cipher = createCipheriv('aes-256-gcm', key, iv);
	cipher.setAAD(associated);
	const ciphertext = Buffer.concat([cipher.update(bytes), cipher.final()]);
	return {
		iv: iv.toString('hex'),
		tag: cipher.getAuthTag().toString('hex'),
		ciphertext: ciphertext.toString('hex'),
	};
}
function open(blob: SealedBytes, key: Buffer, associated: Buffer, min: number, max: number) {
	const decipher = createDecipheriv('aes-256-gcm', key, decode(blob.iv, 12, 12));
	decipher.setAAD(associated);
	decipher.setAuthTag(decode(blob.tag, 16, 16));
	return Buffer.concat([decipher.update(decode(blob.ciphertext, min, max)), decipher.final()]);
}

/** Generate a fresh DEK on each secret revision, protecting both ciphertext and
 * wrapped key with authenticated tenant/credential/provider/revision context. */
export function sealCredential(
	secret: Buffer,
	binding: CredentialBinding,
	kek: VaultKey,
): LocalVaultEnvelope {
	validateKey(kek);
	validateBinding(binding);
	if (!Buffer.isBuffer(secret) || secret.length < 1 || secret.length > 8192)
		throw new Error('Invalid secret length.');
	const dek = randomBytes(32);
	try {
		return {
			algorithm: 'AES-256-GCM',
			keyId: kek.id,
			data: seal(secret, dek, aad(binding, kek.id, 'credential')),
			wrappedKey: seal(dek, kek.key, aad(binding, kek.id, 'dek')),
		};
	} finally {
		dek.fill(0);
	}
}

export function openCredential(
	envelope: VaultEnvelope,
	binding: CredentialBinding,
	kek: VaultKey,
): Buffer {
	validateKey(kek);
	validateBinding(binding);
	if (
		envelope.algorithm !== 'AES-256-GCM' ||
		envelope.keyId !== kek.id ||
		'kind' in envelope.wrappedKey
	)
		throw new Error('Credential key mismatch.');
	const dek = open(envelope.wrappedKey, kek.key, aad(binding, kek.id, 'dek'), 32, 32);
	try {
		return open(envelope.data, dek, aad(binding, kek.id, 'credential'), 1, 8192);
	} finally {
		dek.fill(0);
	}
}

function validExternalBlob(value: string) {
	if (
		typeof value !== 'string' ||
		value.length < 4 ||
		value.length > 16384 ||
		!/^[A-Za-z0-9+/]+={0,2}$/.test(value)
	)
		throw new Error('Invalid external wrapped key.');
	const decoded = Buffer.from(value, 'base64');
	if (decoded.length < 1 || decoded.length > 12288 || decoded.toString('base64') !== value)
		throw new Error('Invalid external wrapped key.');
}
function validateWrapper(wrapper: VaultDekWrapper) {
	if (!/^[a-zA-Z0-9:_-]{1,128}$/.test(wrapper.keyId))
		throw new Error('Invalid external wrapping key identity.');
}
export function externalDekContext(binding: CredentialBinding, keyId: string) {
	validateBinding(binding);
	if (!/^[a-zA-Z0-9:_-]{1,128}$/.test(keyId))
		throw new Error('Invalid external wrapping key identity.');
	return {
		protocol: 'nrj8n-vault-kms-v1',
		tenant: binding.tenantId,
		credential: binding.credentialId,
		provider: binding.provider,
		revision: String(binding.revision),
		keyId,
		purpose: 'dek',
	};
}
export async function sealCredentialWithWrapper(
	secret: Buffer,
	binding: CredentialBinding,
	wrapper: VaultDekWrapper,
): Promise<VaultEnvelope> {
	validateWrapper(wrapper);
	validateBinding(binding);
	if (!Buffer.isBuffer(secret) || secret.length < 1 || secret.length > 8192)
		throw new Error('Invalid secret length.');
	const dek = randomBytes(32);
	try {
		const data = seal(secret, dek, aad(binding, wrapper.keyId, 'credential'));
		const ciphertext = await wrapper.wrap(binding, dek);
		validExternalBlob(ciphertext);
		return {
			algorithm: 'AES-256-GCM',
			keyId: wrapper.keyId,
			data,
			wrappedKey: { kind: 'aws-kms-v1', ciphertext },
		};
	} finally {
		dek.fill(0);
	}
}
export async function openCredentialWithWrapper(
	envelope: VaultEnvelope,
	binding: CredentialBinding,
	wrapper: VaultDekWrapper,
): Promise<Buffer> {
	validateWrapper(wrapper);
	validateBinding(binding);
	if (
		envelope.algorithm !== 'AES-256-GCM' ||
		envelope.keyId !== wrapper.keyId ||
		!('kind' in envelope.wrappedKey) ||
		envelope.wrappedKey.kind !== 'aws-kms-v1'
	)
		throw new Error('External credential key mismatch.');
	validExternalBlob(envelope.wrappedKey.ciphertext);
	const dek = await wrapper.unwrap(binding, envelope.wrappedKey.ciphertext);
	try {
		if (!Buffer.isBuffer(dek) || dek.length !== 32) throw new Error('Invalid external DEK.');
		return open(envelope.data, dek, aad(binding, wrapper.keyId, 'credential'), 1, 8192);
	} finally {
		if (Buffer.isBuffer(dek)) dek.fill(0);
	}
}

/** Keyed, tenant-scoped request identity. Never persist a raw secret hash,
 * which would permit offline guesses for low-entropy credentials. */
export function credentialRequestDigest(
	secret: Buffer,
	tenantId: string,
	actorId: string,
	operation: string,
	requestKey: Buffer,
): string {
	if (!Buffer.isBuffer(requestKey) || requestKey.length !== 32)
		throw new Error('Invalid vault request key.');
	if (!Buffer.isBuffer(secret) || secret.length < 1 || secret.length > 8192)
		throw new Error('Invalid secret length.');
	for (const v of [tenantId, actorId, operation])
		if (!v || typeof v !== 'string' || Buffer.byteLength(v) > 255)
			throw new Error('Invalid vault request scope.');
	return createHmac('sha256', requestKey)
		.update(JSON.stringify(['nrj8n-vault-request-v1', tenantId, actorId, operation]))
		.update('\0')
		.update(secret)
		.digest('hex');
}
