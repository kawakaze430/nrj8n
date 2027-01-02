import { createHash, createHmac } from 'node:crypto';
import {
	CredentialVaultError,
	externalDekContext,
	type CredentialBinding,
	type VaultDekWrapper,
} from 'n8n-core';

export type KmsCredentials = {
	accessKeyId: string;
	secretAccessKey: string;
	sessionToken?: string;
};
export type KmsKeyReference = {
	id: string;
	kind: 'aws-kms';
	keyArn: string;
	region: string;
	credentialSource?: 'environment' | 'default-chain';
};
const fail = () =>
	new CredentialVaultError(
		503,
		'VAULT_KEY_UNAVAILABLE',
		'AWS KMS credential wrapping unavailable.',
	);
const hash = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');
const hmac = (key: string | Buffer, message: string) =>
	createHmac('sha256', key).update(message, 'utf8').digest();

export function kmsHost(key: KmsKeyReference) {
	const match =
		/^arn:(aws|aws-us-gov|aws-cn):kms:([a-z]{2}(?:-gov)?-[a-z]+-\d):\d{12}:key\/(?:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}|mrk-[a-f0-9]{32})$/.exec(
			key.keyArn,
		);
	if (!match || match[2] !== key.region || !/^[a-zA-Z0-9:_-]{1,128}$/.test(key.id)) throw fail();
	const partition = match[1];
	if (
		(partition === 'aws-cn') !== key.region.startsWith('cn-') ||
		(partition === 'aws-us-gov') !== key.region.startsWith('us-gov-')
	)
		throw fail();
	return 'kms.' + key.region + '.amazonaws.com' + (partition === 'aws-cn' ? '.cn' : '');
}
function validCredentials(creds: KmsCredentials) {
	if (
		!/^[A-Z0-9]{16,128}$/.test(creds.accessKeyId) ||
		!/^[A-Za-z0-9/+]{40}$/.test(creds.secretAccessKey) ||
		(creds.sessionToken !== undefined &&
			(!creds.sessionToken ||
				creds.sessionToken.length > 8192 ||
				(/\s/.test(creds.sessionToken) || creds.sessionToken.includes('\0')))) ||
		(creds.accessKeyId.startsWith('ASIA') && !creds.sessionToken)
	)
		throw fail();
}
export function signKmsRequest(
	key: KmsKeyReference,
	credentials: KmsCredentials,
	operation: 'Encrypt' | 'Decrypt',
	body: string,
	now: Date,
) {
	const host = kmsHost(key);
	validCredentials(credentials);
	if (!Number.isFinite(now.getTime())) throw fail();
	const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, ''),
		date = amzDate.slice(0, 8);
	const headers: Record<string, string> = {
		'content-type': 'application/x-amz-json-1.1',
		host,
		'x-amz-content-sha256': hash(body),
		'x-amz-date': amzDate,
		'x-amz-target': 'TrentService.' + operation,
	};
	if (credentials.sessionToken) headers['x-amz-security-token'] = credentials.sessionToken;
	const names = Object.keys(headers).sort(),
		signedHeaders = names.join(';');
	const canonicalHeaders = names
		.map((n) => n + ':' + headers[n].trim().replace(/\s+/g, ' ') + '\n')
		.join('');
	const canonical = ['POST', '/', '', canonicalHeaders, signedHeaders, hash(body)].join('\n');
	const scope = date + '/' + key.region + '/kms/aws4_request',
		toSign = ['AWS4-HMAC-SHA256', amzDate, scope, hash(canonical)].join('\n');
	const dateKey = hmac('AWS4' + credentials.secretAccessKey, date),
		regionKey = hmac(dateKey, key.region),
		serviceKey = hmac(regionKey, 'kms'),
		signingKey = hmac(serviceKey, 'aws4_request');
	try {
		const signature = hmac(signingKey, toSign).toString('hex');
		return {
			url: 'https://' + host + '/',
			headers: {
				...headers,
				authorization:
					'AWS4-HMAC-SHA256 Credential=' +
					credentials.accessKeyId +
					'/' +
					scope +
					', SignedHeaders=' +
					signedHeaders +
					', Signature=' +
					signature,
			},
		};
	} finally {
		dateKey.fill(0);
		regionKey.fill(0);
		serviceKey.fill(0);
		signingKey.fill(0);
	}
}
function decode(value: unknown, max: number) {
	if (typeof value !== 'string' || value.length > max * 2 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value))
		throw fail();
	const data = Buffer.from(value, 'base64');
	if (!data.length || data.length > max || data.toString('base64') !== value) {
		data.fill(0);
		throw fail();
	}
	return data;
}
async function responseObject(response: Response) {
	if (
		!response.ok ||
		!response.body ||
		!response.headers.get('content-type')?.includes('application/x-amz-json-1.1')
	)
		throw fail();
	const reader = response.body.getReader(),
		decoder = new TextDecoder('utf-8', { fatal: true });
	let raw = '',
		size = 0;
	try {
		for (;;) {
			const chunk = await reader.read();
			if (chunk.done) break;
			size += chunk.value.byteLength;
			if (size > 65536) throw fail();
			raw += decoder.decode(chunk.value, { stream: true });
		}
		const result: unknown = JSON.parse(raw + decoder.decode());
		if (!result || typeof result !== 'object' || Array.isArray(result)) throw fail();
		return result as Record<string, unknown>;
	} finally {
		await reader.cancel().catch(() => undefined);
		reader.releaseLock();
	}
}
/** Real AWS KMS Encrypt/Decrypt over signed TLS requests. The KEK never leaves KMS.
 * Credentials are operator-provided AWS short-lived credentials, not tenant input. */
export class AwsKmsDekWrapper implements VaultDekWrapper {
	readonly keyId: string;
	constructor(
		private readonly reference: KmsKeyReference,
		private readonly credentials: () => KmsCredentials | Promise<KmsCredentials>,
		private readonly transport: typeof fetch = fetch,
		private readonly clock: () => Date = () => new Date(),
	) {
		kmsHost(reference);
		this.keyId = reference.id;
	}
	private async call(operation: 'Encrypt' | 'Decrypt', payload: Record<string, unknown>) {
		try {
			const body = JSON.stringify(payload),
				signed = signKmsRequest(
					this.reference,
					await this.credentials(),
					operation,
					body,
					this.clock(),
				);
			return await responseObject(
				await this.transport(signed.url, {
					method: 'POST',
					headers: signed.headers,
					body,
					redirect: 'error',
					signal: AbortSignal.timeout(8000),
				}),
			);
		} catch {
			throw fail();
		}
	}
	async wrap(binding: CredentialBinding, dek: Buffer) {
		if (!Buffer.isBuffer(dek) || dek.length !== 32) throw fail();
		const result = await this.call('Encrypt', {
			KeyId: this.reference.keyArn,
			EncryptionAlgorithm: 'SYMMETRIC_DEFAULT',
			EncryptionContext: externalDekContext(binding, this.keyId),
			Plaintext: dek.toString('base64'),
		});
		if (
			result.KeyId !== this.reference.keyArn ||
			result.EncryptionAlgorithm !== 'SYMMETRIC_DEFAULT'
		)
			throw fail();
		const blob = decode(result.CiphertextBlob, 6144);
		try {
			return blob.toString('base64');
		} finally {
			blob.fill(0);
		}
	}
	async unwrap(binding: CredentialBinding, ciphertext: string) {
		const blob = decode(ciphertext, 6144);
		let result: Record<string, unknown>;
		try {
			result = await this.call('Decrypt', {
				KeyId: this.reference.keyArn,
				EncryptionAlgorithm: 'SYMMETRIC_DEFAULT',
				EncryptionContext: externalDekContext(binding, this.keyId),
				CiphertextBlob: blob.toString('base64'),
			});
		} finally {
			blob.fill(0);
		}
		if (
			result.KeyId !== this.reference.keyArn ||
			result.EncryptionAlgorithm !== 'SYMMETRIC_DEFAULT'
		)
			throw fail();
		const plaintext = decode(result.Plaintext, 32);
		if (plaintext.length !== 32) {
			plaintext.fill(0);
			throw fail();
		}
		return plaintext;
	}
}
