import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { AwsKmsDekWrapper, signKmsRequest, type KmsKeyReference } from '../nrj8n-aws-kms-wrapper';
import { sealCredentialWithWrapper, openCredentialWithWrapper } from 'n8n-core';

const reference: KmsKeyReference = {
	id: 'kms',
	kind: 'aws-kms',
	region: 'us-east-1',
	keyArn: 'arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111',
};
const credentials = { accessKeyId: 'AKIAEXAMPLEKEY1234567', secretAccessKey: 'a'.repeat(40) };
const binding = { tenantId: 'tenant', credentialId: 'credential', provider: 'oauth', revision: 1 };
describe('AWS KMS signed envelope protocol', () => {
	it('uses exact signed JSON endpoint and rejects wrong key/tenant/revision/response', async () => {
		const key = randomBytes(32);
		let bad = false;
		const transport = vi.fn<typeof fetch>().mockImplementation(async (url, init) => {
			expect(String(url)).toBe('https://kms.us-east-1.amazonaws.com/');
			const headers = new Headers(init?.headers),
				body = JSON.parse(String(init?.body)),
				aad = Buffer.from(JSON.stringify(body.EncryptionContext));
			expect(headers.get('authorization')).toContain(
				'Credential=' + credentials.accessKeyId + '/20270102/us-east-1/kms/aws4_request',
			);
			let result;
			if (headers.get('x-amz-target') === 'TrentService.Encrypt') {
				const iv = randomBytes(12),
					c = createCipheriv('aes-256-gcm', key, iv);
				c.setAAD(aad);
				const dek = Buffer.from(body.Plaintext, 'base64');
				expect(dek.length).toBe(32);
				result = {
					CiphertextBlob: Buffer.concat([iv, c.update(dek), c.final(), c.getAuthTag()]).toString(
						'base64',
					),
				};
				dek.fill(0);
			} else {
				try {
					const bytes = Buffer.from(body.CiphertextBlob, 'base64'),
						d = createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12));
					d.setAAD(aad);
					d.setAuthTag(bytes.subarray(-16));
					result = {
						Plaintext: Buffer.concat([d.update(bytes.subarray(12, -16)), d.final()]).toString(
							'base64',
						),
					};
				} catch {
					return new Response('denied', { status: 400 });
				}
			}
			return new Response(
				JSON.stringify({
					...result,
					KeyId: bad ? 'wrong-key' : reference.keyArn,
					EncryptionAlgorithm: 'SYMMETRIC_DEFAULT',
				}),
				{ headers: { 'content-type': 'application/x-amz-json-1.1' } },
			);
		});
		const wrapper = new AwsKmsDekWrapper(
			reference,
			() => credentials,
			transport,
			() => new Date('2027-01-02T12:00:00Z'),
		);
		const encrypted = await sealCredentialWithWrapper(
			Buffer.from('private-secret'),
			binding,
			wrapper,
		);
		expect(encrypted.wrappedKey).toMatchObject({ kind: 'aws-kms-v1' });
		expect((await openCredentialWithWrapper(encrypted, binding, wrapper)).toString()).toBe(
			'private-secret',
		);
		await expect(
			openCredentialWithWrapper(encrypted, { ...binding, tenantId: 'other' }, wrapper),
		).rejects.toThrow();
		await expect(
			openCredentialWithWrapper(encrypted, { ...binding, revision: 2 }, wrapper),
		).rejects.toThrow();
		bad = true;
		await expect(openCredentialWithWrapper(encrypted, binding, wrapper)).rejects.toThrow();
		expect(() =>
			signKmsRequest(
				{ ...reference, region: 'us-west-2' },
				credentials,
				'Encrypt',
				'{}',
				new Date(),
			),
		).toThrow();
	});
});
