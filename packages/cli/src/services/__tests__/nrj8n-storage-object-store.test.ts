import { createHash, generateKeyPairSync, verify } from 'node:crypto';
import { vi } from 'vitest';
import {
	StorageObjectStore,
	StorageProviderSchema,
	signStorageS3,
} from '../nrj8n-storage-object-store';

const sha = (b: string | Buffer) => createHash('sha256').update(b).digest('hex');
const tenant = 'tenant-fixture',
	key =
		'nrj8n-f17/' +
		sha(JSON.stringify(tenant)) +
		'/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222';
const now = () => new Date('2013-05-24T00:00:00.000Z');
const bytes = Buffer.from('fixture ciphertext manifest');
describe('F17 actual provider request integrity', () => {
	it('matches the published AWS SigV4 GET vector', () => {
		const h = signStorageS3(
			'GET',
			new URL('https://examplebucket.s3.amazonaws.com/test.txt'),
			Buffer.alloc(0),
			'us-east-1',
			{
				accessKey: 'AKIAIOSFODNN7' + 'EXAMPLE',
				secretKey: 'wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYEXAMPLEKEY',
			},
			now(),
			{ range: 'bytes=0-9' },
		);
		expect(h.authorization).toContain(
			'Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41',
		);
	});
	it('signs conditional S3 writes, verifies scope, bounds response and never follows redirects', async () => {
		const config = StorageProviderSchema.parse({
			kind: 's3',
			bucket: 'fixture-bucket',
			region: 'us-east-1',
			accessKeyEnv: 'NRJ8N_F17_SECRET_ACCESS',
			secretKeyEnv: 'NRJ8N_F17_SECRET_SECRET',
		});
		const fetcher = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(new Response(null, { status: 404 }))
			.mockResolvedValueOnce(new Response(null, { status: 200 }))
			.mockResolvedValueOnce(new Response(new Uint8Array(bytes)))
			.mockResolvedValueOnce(
				new Response('x', { headers: { 'content-length': String(13 * 1024 * 1024) } }),
			);
		const client = new StorageObjectStore(
			(k) => (k.endsWith('ACCESS') ? 'TESTACCESSKEY123' : 'test-secret'),
			fetcher,
			now,
		);
		expect(await client.read(config, tenant, key)).toEqual({ state: 'missing' });
		await client.put(config, tenant, key, bytes, sha(bytes));
		expect(await client.read(config, tenant, key)).toEqual({ state: 'found', bytes });
		expect(await client.read(config, tenant, key)).toEqual({ state: 'unavailable' });
		expect(await client.read(config, 'foreign', key)).toEqual({ state: 'unavailable' });
		await expect(client.put(config, tenant, key, bytes, 'a'.repeat(64))).rejects.toMatchObject({
			code: 'STORAGE_PROVIDER_SCOPE',
		});
		expect(fetcher).toHaveBeenCalledTimes(4);
		const [url, init] = fetcher.mock.calls[1],
			headers = new Headers(init?.headers);
		expect(String(url)).toContain('fixture-bucket.s3.us-east-1.amazonaws.com/');
		expect(init?.redirect).toBe('error');
		expect(headers.get('if-none-match')).toBe('*');
		expect(headers.get('x-amz-content-sha256')).toBe(sha(bytes));
		expect(headers.get('authorization')).toContain('if-none-match');
	});
	it('exchanges a signed Google service account assertion and requires create-only generation', async () => {
		const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }),
			pem = rsa.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
		const config = StorageProviderSchema.parse({
			kind: 'gcs',
			bucket: 'fixture-bucket',
			serviceAccountEmail: 'fixture@example.test',
			privateKeyEnv: 'NRJ8N_F17_SECRET_GCS',
		});
		const fetcher = vi.fn<typeof fetch>().mockImplementation(async (source, init) => {
			const url = new URL(String(source));
			expect(init?.redirect).toBe('error');
			if (url.hostname === 'oauth2.googleapis.com') {
				const form = new URLSearchParams(String(init?.body)),
					assertion = String(form.get('assertion')),
					[a, b, s] = assertion.split('.');
				expect(
					verify(
						'RSA-SHA256',
						Buffer.from(a + '.' + b),
						rsa.publicKey,
						Buffer.from(s, 'base64url'),
					),
				).toBe(true);
				expect(JSON.parse(Buffer.from(b, 'base64url').toString())).toMatchObject({
					iss: 'fixture@example.test',
					aud: 'https://oauth2.googleapis.com/token',
				});
				return new Response(
					JSON.stringify({
						access_token: 'fixture-token-01234567890',
						token_type: 'Bearer',
						expires_in: 3600,
					}),
				);
			}
			expect(url.hostname).toBe('storage.googleapis.com');
			expect(new Headers(init?.headers).get('authorization')).toBe(
				'Bearer fixture-token-01234567890',
			);
			if (init?.method === 'POST') {
				expect(url.searchParams.get('ifGenerationMatch')).toBe('0');
				expect(url.searchParams.get('name')).toBe(key);
				return new Response('{}');
			}
			expect(url.searchParams.get('alt')).toBe('media');
			return new Response(new Uint8Array(bytes));
		});
		const client = new StorageObjectStore(() => pem, fetcher, now);
		await client.put(config, tenant, key, bytes, sha(bytes));
		expect(await client.read(config, tenant, key)).toEqual({ state: 'found', bytes });
		expect(fetcher).toHaveBeenCalledTimes(3);
	});
});
