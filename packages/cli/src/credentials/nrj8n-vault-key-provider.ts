import { SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import type { VaultKey, VaultKeyProvider, VaultDekWrapper } from 'n8n-core';
import { CredentialVaultError } from 'n8n-core';
import { z } from 'zod';
import {
	AwsKmsDekWrapper,
	kmsHost,
	type KmsKeyReference,
	type KmsCredentials,
} from './nrj8n-aws-kms-wrapper';

const KeyName = z.string().regex(/^NRJ8N_F07_KEY_[A-Z0-9_]{1,100}$/);
const KeyId = z.string().regex(/^[a-zA-Z0-9:_-]{1,128}$/);
const Tenant = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/);
const Provider = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9:_-]{0,119}$/);
const EnvKey = z.object({ id: KeyId, env: KeyName }).strict();
const AwsKey = z
	.object({
		id: KeyId,
		kind: z.literal('aws-kms'),
		keyArn: z.string().max(256),
		region: z.string().max(32),
		credentialSource: z.enum(['environment', 'default-chain']).default('environment'),
	})
	.strict();
const Keyring = z
	.object({
		version: z.literal(1),
		requestKeyEnv: KeyName,
		tenants: z
			.array(
				z
					.object({
						tenantId: Tenant,
						activeKeyId: KeyId,
						keys: z
							.array(z.union([EnvKey, AwsKey]))
							.min(1)
							.max(32),
						providers: z.array(Provider).min(1).max(100),
					})
					.strict(),
			)
			.min(1)
			.max(1000),
	})
	.strict();
type TenantKeyring = z.infer<typeof Keyring>['tenants'][number];

function unavailable() {
	return new CredentialVaultError(
		503,
		'VAULT_KEY_UNAVAILABLE',
		'Credential vault key provider unavailable.',
	);
}

/** Operator-managed, versioned key references. Do not expose the ring or key material
 * through tenant settings, credential expressions, logs or an HTTP response.
 * An external secret manager may inject these values into the process; the
 * application does not grant a project member access to its encryption KEK. */
export class ConfiguredNrj8nVaultKeys implements VaultKeyProvider {
	private readonly tenants = new Map<string, TenantKeyring>();
	private readonly requestKeyEnv: string;

	constructor(
		raw: string,
		private readonly loadSecret: (name: string) => string | undefined,
		private readonly transport: typeof fetch = fetch,
	) {
		if (!raw || Buffer.byteLength(raw, 'utf8') > 65536) throw unavailable();
		let config: z.infer<typeof Keyring>;
		try {
			config = Keyring.parse(JSON.parse(raw));
		} catch {
			throw unavailable();
		}
		this.requestKeyEnv = config.requestKeyEnv;
		const envNames = new Set([config.requestKeyEnv]);
		const kmsArns = new Set<string>();
		for (const tenant of config.tenants) {
			if (
				this.tenants.has(tenant.tenantId) ||
				new Set(tenant.keys.map((key) => key.id)).size !== tenant.keys.length ||
				new Set(tenant.providers).size !== tenant.providers.length ||
				!tenant.keys.some((key) => key.id === tenant.activeKeyId)
			)
				throw unavailable();
			for (const key of tenant.keys) {
				if ('env' in key) {
					if (envNames.has(key.env)) throw unavailable();
					envNames.add(key.env);
				} else {
					kmsHost(key);
					if (kmsArns.has(key.keyArn)) throw unavailable();
					kmsArns.add(key.keyArn);
				}
			}
			this.tenants.set(tenant.tenantId, tenant);
		}
	}

	hasTenant(tenantId: string) {
		return this.tenants.has(tenantId);
	}

	allowsProvider(tenantId: string, provider: string) {
		return this.tenants.get(tenantId)?.providers.includes(provider) === true;
	}

	private secret(env: string): Buffer {
		const raw = this.loadSecret(env);
		if (!raw || !/^[a-f0-9]{64}$/.test(raw)) throw unavailable();
		const bytes = Buffer.from(raw, 'hex');
		if (bytes.every((byte) => byte === 0)) throw unavailable();
		return bytes;
	}

	requestKey(): Buffer {
		return this.secret(this.requestKeyEnv);
	}

	private keyFor(tenantId: string, id: string): VaultKey | null {
		const key = this.tenants.get(tenantId)?.keys.find((candidate) => candidate.id === id);
		if (!key || !('env' in key)) return null;
		const material = this.secret(key.env);
		// A configuration mistake must not reuse the idempotency HMAC key as a KEK.
		const requestKey = this.requestKey();
		try {
			if (material.equals(requestKey)) {
				material.fill(0);
				throw unavailable();
			}
			return { id, key: material };
		} finally {
			requestKey.fill(0);
		}
	}

	private async awsCredentials(ref: KmsKeyReference): Promise<KmsCredentials> {
		if (ref.credentialSource === 'default-chain') {
			// Reuse the repository-pinned AWS client's default credential provider chain.
			// No Secrets Manager API operation is invoked; only resolve IAM credentials.
			const client = new SecretsManagerClient({ region: ref.region });
			try {
				const resolved = await client.config.credentials();
				return {
					accessKeyId: resolved.accessKeyId,
					secretAccessKey: resolved.secretAccessKey,
					sessionToken: resolved.sessionToken,
				};
			} catch {
				throw unavailable();
			} finally {
				client.destroy();
			}
		}
		const accessKeyId = this.loadSecret('AWS_ACCESS_KEY_ID'),
			secretAccessKey = this.loadSecret('AWS_SECRET_ACCESS_KEY'),
			sessionToken = this.loadSecret('AWS_SESSION_TOKEN');
		if (!accessKeyId || !secretAccessKey) throw unavailable();
		return { accessKeyId, secretAccessKey, sessionToken };
	}
	private wrapperFor(tenantId: string, id: string): VaultDekWrapper | null {
		const key = this.tenants.get(tenantId)?.keys.find((candidate) => candidate.id === id);
		if (!key || 'env' in key) return null;
		return new AwsKmsDekWrapper(key, async () => await this.awsCredentials(key), this.transport);
	}
	async activeWrapper(tenantId: string): Promise<VaultDekWrapper | null> {
		const tenant = this.tenants.get(tenantId);
		if (!tenant) throw unavailable();
		return this.wrapperFor(tenantId, tenant.activeKeyId);
	}
	async resolveWrapper(tenantId: string, keyId: string): Promise<VaultDekWrapper | null> {
		return this.wrapperFor(tenantId, keyId);
	}
	releaseKey(key: VaultKey) {
		key.key.fill(0);
	}

	async activeKey(tenantId: string): Promise<VaultKey> {
		const id = this.tenants.get(tenantId)?.activeKeyId;
		const key = id ? this.keyFor(tenantId, id) : null;
		if (!key) throw unavailable();
		return key;
	}

	async resolveKey(tenantId: string, keyId: string): Promise<VaultKey | null> {
		return this.keyFor(tenantId, keyId);
	}
}
