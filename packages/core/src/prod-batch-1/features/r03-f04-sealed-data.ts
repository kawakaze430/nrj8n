import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';

export interface AgentEncryptionScope {
	readonly tenantId: string;
	readonly actorId: string;
	readonly idempotencyKey: string;
}

export interface SealedAgentData {
	readonly alg: 'AES-256-GCM';
	readonly iv: string;
	readonly tag: string;
	readonly ciphertext: string;
}

function keyBytes(secret: string, purpose: 'encryption' | 'digest') {
	if (!/^[a-f0-9]{64}$/i.test(secret)) throw new Error('Invalid agent data encryption key.');
	return createHmac('sha256', Buffer.from(secret, 'hex'))
		.update(`nrj8n-f04-key-v1:${purpose}`)
		.digest();
}

function aad(scope: AgentEncryptionScope, purpose: 'prompt' | 'result') {
	return Buffer.from(
		JSON.stringify(['nrj8n-f04-v1', scope.tenantId, scope.actorId, scope.idempotencyKey, purpose]),
		'utf8',
	);
}

export function agentRequestDigest(secret: string, value: string) {
	return createHmac('sha256', keyBytes(secret, 'digest'))
		.update('nrj8n-f04-request-v1\0')
		.update(value)
		.digest('hex');
}

export function sealAgentData(
	secret: string,
	scope: AgentEncryptionScope,
	purpose: 'prompt' | 'result',
	data: string,
): SealedAgentData {
	if (Buffer.byteLength(data, 'utf8') > 256 * 1024)
		throw new RangeError('Agent data persistence limit exceeded.');
	const iv = randomBytes(12);
	const cipher = createCipheriv('aes-256-gcm', keyBytes(secret, 'encryption'), iv);
	cipher.setAAD(aad(scope, purpose));
	const ciphertext = Buffer.concat([cipher.update(data, 'utf8'), cipher.final()]);
	return {
		alg: 'AES-256-GCM',
		iv: iv.toString('base64'),
		tag: cipher.getAuthTag().toString('base64'),
		ciphertext: ciphertext.toString('base64'),
	};
}

export function openAgentData(
	secret: string,
	scope: AgentEncryptionScope,
	purpose: 'prompt' | 'result',
	data: SealedAgentData,
) {
	if (data.alg !== 'AES-256-GCM' || data.ciphertext.length > 350_000)
		throw new Error('Invalid encrypted agent data.');
	const iv = Buffer.from(data.iv, 'base64');
	const tag = Buffer.from(data.tag, 'base64');
	if (iv.length !== 12 || tag.length !== 16) throw new Error('Invalid encrypted agent data.');
	const decipher = createDecipheriv('aes-256-gcm', keyBytes(secret, 'encryption'), iv);
	decipher.setAAD(aad(scope, purpose));
	decipher.setAuthTag(tag);
	return Buffer.concat([
		decipher.update(Buffer.from(data.ciphertext, 'base64')),
		decipher.final(),
	]).toString('utf8');
}
