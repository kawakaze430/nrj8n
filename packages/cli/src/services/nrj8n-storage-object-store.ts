import { createHash, createHmac, createPrivateKey, sign } from 'node:crypto';
import { StoragePartitionError } from 'n8n-core';
import { z } from 'zod';

const limit = 12 * 1024 * 1024;
const secret = z.string().regex(/^NRJ8N_F17_SECRET_[A-Z0-9_]{1,100}$/);
const bucket = z
	.string()
	.regex(/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/)
	.refine((v) => !v.includes('..'));
const region = z.string().regex(/^[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+$/);
const prefix = z
	.string()
	.regex(/^(?:[A-Za-z0-9_-]+\/){0,5}$/)
	.max(200)
	.default('');
const origin = z
	.string()
	.url()
	.refine((v) => {
		try {
			const u = new URL(v);
			return (
				u.protocol === 'https:' &&
				!u.username &&
				!u.password &&
				u.pathname === '/' &&
				!u.search &&
				!u.hash
			);
		} catch {
			return false;
		}
	});
const S3 = z
	.object({
		kind: z.literal('s3'),
		bucket,
		prefix,
		region,
		origin: origin.optional(),
		accessKeyEnv: secret,
		secretKeyEnv: secret,
		sessionTokenEnv: secret.optional(),
	})
	.strict();
const Gcs = z
	.object({
		kind: z.literal('gcs'),
		bucket,
		prefix,
		serviceAccountEmail: z.string().email(),
		privateKeyEnv: secret,
	})
	.strict();
export const StorageProviderSchema = z.discriminatedUnion('kind', [S3, Gcs]);
export type StorageProviderConfig = z.infer<typeof StorageProviderSchema>;
type S3Credentials = { accessKey: string; secretKey: string; sessionToken?: string };
type Method = 'GET' | 'PUT';
const hash = (v: string | Uint8Array) => createHash('sha256').update(v).digest('hex');
const hmac = (key: string | Buffer, value: string) =>
	createHmac('sha256', key).update(value).digest();
const unavailable = () =>
	new StoragePartitionError(503, 'STORAGE_PROVIDER_UNAVAILABLE', 'Object store unavailable.');
const conflict = () =>
	new StoragePartitionError(409, 'STORAGE_PROVIDER_SCOPE', 'Object store scope mismatch.');
const encode = (s: string) =>
	encodeURIComponent(s).replace(
		/[!'()*]/g,
		(c) => '%' + c.charCodeAt(0).toString(16).toUpperCase(),
	);
const validKey = /^nrj8n-f17\/[a-f0-9]{64}\/[a-f0-9-]{36}\/[a-f0-9-]{36}$/;
export const providerBindingDigest = (config: StorageProviderConfig) =>
	hash(
		JSON.stringify([
			config.kind,
			config.bucket,
			config.prefix,
			config.kind === 's3' ? config.region : '',
			config.kind === 's3' ? (config.origin ?? '') : '',
			config.kind === 'gcs' ? config.serviceAccountEmail : '',
		]),
	);
/** SigV4, including the exact conditional write header and payload SHA256. No normalization of S3 object paths. */
export function signStorageS3(
	method: Method,
	url: URL,
	body: Uint8Array,
	regionName: string,
	cred: S3Credentials,
	now: Date,
	extra: Record<string, string> = {},
) {
	if (
		url.protocol !== 'https:' ||
		url.username ||
		url.password ||
		url.search ||
		url.hash ||
		!/^[A-Z0-9-]{8,128}$/.test(cred.accessKey) ||
		!cred.secretKey
	)
		throw unavailable();
	const date = now.toISOString().replace(/[:-]|\.\d{3}/g, ''),
		day = date.slice(0, 8);
	const payloadHash = hash(body),
		headers: Record<string, string> = {
			...extra,
			host: url.host,
			'x-amz-content-sha256': payloadHash,
			'x-amz-date': date,
		};
	if (cred.sessionToken) headers['x-amz-security-token'] = cred.sessionToken;
	const names = Object.keys(headers).sort();
	const canonicalHeaders = names
		.map((key) => {
			if (!/^[a-z0-9-]+$/.test(key) || /[\r\n]/.test(headers[key])) throw unavailable();
			return key + ':' + headers[key].trim().replace(/\s+/g, ' ') + '\n';
		})
		.join('');
	const signedHeaders = names.join(';'),
		canonical = [method, url.pathname, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
	const scope = day + '/' + regionName + '/s3/aws4_request';
	const toSign = ['AWS4-HMAC-SHA256', date, scope, hash(canonical)].join('\n');
	const key = hmac(
		hmac(hmac(hmac('AWS4' + cred.secretKey, day), regionName), 's3'),
		'aws4_request',
	);
	return {
		...headers,
		authorization:
			'AWS4-HMAC-SHA256 Credential=' +
			cred.accessKey +
			'/' +
			scope +
			',SignedHeaders=' +
			signedHeaders +
			',Signature=' +
			hmac(key, toSign).toString('hex'),
	};
}
async function bounded(response: Response, max = limit): Promise<Buffer> {
	const length = response.headers.get('content-length');
	if (length !== null && (!/^\d+$/.test(length) || Number(length) > max)) {
		await response.body?.cancel();
		throw unavailable();
	}
	if (!response.body) throw unavailable();
	const reader = response.body.getReader();
	const chunks: Buffer[] = [];
	let total = 0;
	try {
		while (true) {
			const next = await reader.read();
			if (next.done) break;
			total += next.value.byteLength;
			if (total > max) {
				await reader.cancel();
				throw unavailable();
			}
			chunks.push(Buffer.from(next.value));
		}
	} finally {
		reader.releaseLock();
	}
	return Buffer.concat(chunks, total);
}
const Token = z.object({
	access_token: z.string().min(16).max(8192),
	token_type: z.string().refine((v) => v.toLowerCase() === 'bearer'),
	expires_in: z.number().int().min(60).max(3600),
});
export class StorageObjectStore {
	private readonly tokens = new Map<string, { value: string; expires: number }>();
	constructor(
		private readonly env: (key: string) => string | undefined = (key) => process.env[key],
		private readonly transport: typeof fetch = async (input, init) => await fetch(input, init),
		private readonly clock: () => Date = () => new Date(),
	) {}
	private value(key: string) {
		const v = this.env(key);
		if (!v || v.length > 32768 || v.includes('\0')) throw unavailable();
		return v;
	}
	private async googleToken(config: z.infer<typeof Gcs>) {
		const privateKey = this.value(config.privateKeyEnv),
			now = Math.floor(this.clock().getTime() / 1000);
		const cacheKey = hash(config.serviceAccountEmail + '\0' + privateKey),
			cached = this.tokens.get(cacheKey);
		if (cached && cached.expires > now + 60) return cached.value;
		const key = createPrivateKey(privateKey);
		if (key.asymmetricKeyType !== 'rsa' || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048)
			throw unavailable();
		const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
		const jwt =
			part({ alg: 'RS256', typ: 'JWT' }) +
			'.' +
			part({
				iss: config.serviceAccountEmail,
				scope: 'https://www.googleapis.com/auth/devstorage.read_write',
				aud: 'https://oauth2.googleapis.com/token',
				iat: now,
				exp: now + 600,
			});
		const assertion = jwt + '.' + sign('RSA-SHA256', Buffer.from(jwt), key).toString('base64url');
		const response = await this.transport('https://oauth2.googleapis.com/token', {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({
				grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
				assertion,
			}),
			redirect: 'error',
			signal: AbortSignal.timeout(15000),
		});
		if (!response.ok) {
			await response.body?.cancel();
			throw unavailable();
		}
		const token = Token.parse(JSON.parse((await bounded(response, 16384)).toString('utf8')));
		if (this.tokens.size >= 100) this.tokens.clear();
		this.tokens.set(cacheKey, { value: token.access_token, expires: now + token.expires_in });
		return token.access_token;
	}
	private key(config: StorageProviderConfig, tenantId: string, key: string) {
		if (!validKey.test(key) || !key.startsWith('nrj8n-f17/' + hash(JSON.stringify(tenantId)) + '/'))
			throw conflict();
		return config.prefix + key;
	}
	private async request(
		config: StorageProviderConfig,
		tenantId: string,
		key: string,
		method: Method,
		bytes: Buffer = Buffer.alloc(0),
	) {
		const object = this.key(config, tenantId, key);
		if (config.kind === 's3') {
			const encoded = object.split('/').map(encode).join('/');
			const url = config.origin
				? new URL('/' + encode(config.bucket) + '/' + encoded, config.origin)
				: new URL(
						'https://' + config.bucket + '.s3.' + config.region + '.amazonaws.com/' + encoded,
					);
			const cred = {
				accessKey: this.value(config.accessKeyEnv),
				secretKey: this.value(config.secretKeyEnv),
				...(config.sessionTokenEnv ? { sessionToken: this.value(config.sessionTokenEnv) } : {}),
			};
			const headers = signStorageS3(
				method,
				url,
				bytes,
				config.region,
				cred,
				this.clock(),
				method === 'PUT'
					? { 'if-none-match': '*', 'content-type': 'application/octet-stream' }
					: {},
			);
			return await this.transport(url, {
				method,
				headers,
				...(method === 'PUT' ? { body: new Uint8Array(bytes) } : {}),
				redirect: 'error',
				signal: AbortSignal.timeout(20000),
			});
		}
		const token = await this.googleToken(config),
			put = method === 'PUT';
		const url = put
			? new URL(
					'https://storage.googleapis.com/upload/storage/v1/b/' + encode(config.bucket) + '/o',
				)
			: new URL(
					'https://storage.googleapis.com/storage/v1/b/' +
						encode(config.bucket) +
						'/o/' +
						encode(object),
				);
		if (put) {
			url.searchParams.set('uploadType', 'media');
			url.searchParams.set('name', object);
			url.searchParams.set('ifGenerationMatch', '0');
		} else url.searchParams.set('alt', 'media');
		return await this.transport(url, {
			method: put ? 'POST' : 'GET',
			headers: {
				authorization: 'Bearer ' + token,
				...(put ? { 'content-type': 'application/octet-stream' } : {}),
			},
			...(put ? { body: new Uint8Array(bytes) } : {}),
			redirect: 'error',
			signal: AbortSignal.timeout(20000),
		});
	}
	async read(
		config: StorageProviderConfig,
		tenantId: string,
		key: string,
	): Promise<{ state: 'missing' } | { state: 'unavailable' } | { state: 'found'; bytes: Buffer }> {
		try {
			const response = await this.request(config, tenantId, key, 'GET');
			if (response.status === 404) {
				await response.body?.cancel();
				return { state: 'missing' };
			}
			if (response.status !== 200) {
				await response.body?.cancel();
				return { state: 'unavailable' };
			}
			return { state: 'found', bytes: await bounded(response) };
		} catch {
			return { state: 'unavailable' };
		}
	}
	async put(
		config: StorageProviderConfig,
		tenantId: string,
		key: string,
		bytes: Buffer,
		digest: string,
	) {
		if (bytes.length < 1 || bytes.length > limit || hash(bytes) !== digest) throw conflict();
		const response = await this.request(config, tenantId, key, 'PUT', bytes);
		// A 412 indicates another creator won. Only exact subsequent readback certifies evidence.
		await response.body?.cancel();
		if (![200, 201, 412].includes(response.status)) throw unavailable();
	}
}
