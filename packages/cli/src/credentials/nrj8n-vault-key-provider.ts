import type { VaultKey, VaultKeyProvider } from 'n8n-core';
import { CredentialVaultError } from 'n8n-core';
import { z } from 'zod';

const KeyName = z.string().regex(/^NRJ8N_F07_KEY_[A-Z0-9_]{1,100}$/);
const KeyId = z.string().regex(/^[a-zA-Z0-9:_-]{1,128}$/);
const Tenant = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/);
const Provider = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9:_-]{0,119}$/);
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
							.array(z.object({ id: KeyId, env: KeyName }).strict())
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
		for (const tenant of config.tenants) {
			if (
				this.tenants.has(tenant.tenantId) ||
				new Set(tenant.keys.map((key) => key.id)).size !== tenant.keys.length ||
				new Set(tenant.providers).size !== tenant.providers.length ||
				!tenant.keys.some((key) => key.id === tenant.activeKeyId)
			)
				throw unavailable();
			for (const key of tenant.keys) {
				if (envNames.has(key.env)) throw unavailable();
				envNames.add(key.env);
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
		if (!key) return null;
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
