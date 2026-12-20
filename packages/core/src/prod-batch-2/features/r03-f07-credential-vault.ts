import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	aes256GcmDecrypt,
	aes256GcmEncrypt,
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	type EncryptedBlob,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch2FeatureRepository } from '../db/batch2-postgres-repository';

/**
 * R03-F07 — Credential Vault & OAuth Broker
 * - AES-256-GCM envelope encryption for OAuth access/refresh tokens & API secrets
 * - Zero plaintext secret exposure in persisted payloads or API responses
 * - Token rotation tracking & [SES-2] circuit breaker fallback
 */

export const CreateCredentialVaultSchema = z.object({
	credentialName: z.string().min(1).max(200),
	provider: z.string().min(1).max(120),
	secretValue: z.string().min(1).max(8192),
	oauthScopes: z.array(z.string().min(1)).default([]),
	expiresInSeconds: z.number().int().min(60).max(31_536_000).default(3600),
});

export const UpdateCredentialVaultSchema = z.object({
	version: z.number().int().min(1),
	action: z.enum(['rotate', 'revoke', 'refresh']),
	newSecretValue: z.string().min(1).max(8192).optional(),
	expiresInSeconds: z.number().int().min(60).max(31_536_000).optional(),
});

export interface CredentialVaultPayload {
	readonly credentialName: string;
	readonly provider: string;
	readonly oauthScopes: readonly string[];
	readonly encryptedSecret: EncryptedBlob;
	readonly secretFingerprintSha256: string;
	readonly rotationCount: number;
	readonly expiresAt: string;
	readonly cloudEvent: CloudEventEnvelope<{ credentialName: string; provider: string }>;
	readonly degradedFallbackUsed: boolean;
}

export class CredentialVaultService {
	private readonly repo: PostgresBatch2FeatureRepository<CredentialVaultPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly encryptionKeyHex: string;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly oauthBrokerSyncFn?: (provider: string) => Promise<void>;

	constructor(params: {
		repo: PostgresBatch2FeatureRepository<CredentialVaultPayload>;
		ledger: PostgresUsageLedgerRepository;
		encryptionKeyHex: string;
		circuitBreaker?: SlidingWindowCircuitBreaker;
		oauthBrokerSyncFn?: (provider: string) => Promise<void>;
	}) {
		if (!/^[0-9a-fA-F]{64}$/.test(params.encryptionKeyHex)) {
			throw new Error('NRJ8N_ENCRYPTION_KEY must be a 64-character hex string (32 bytes).');
		}
		this.repo = params.repo;
		this.ledger = params.ledger;
		this.encryptionKeyHex = params.encryptionKeyHex;
		this.circuitBreaker = params.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.oauthBrokerSyncFn = params.oauthBrokerSyncFn;
	}

	public async create(
		principal: { tenantId: string; actorId: string },
		idempotencyKey: string,
		rawInput: z.infer<typeof CreateCredentialVaultSchema>,
	): Promise<{
		record: FeatureStateRow<CredentialVaultPayload>;
		deduplicated: boolean;
		degradedFallbackUsed: boolean;
	}> {
		const startMs = Date.now();
		const input = CreateCredentialVaultSchema.parse(rawInput);

		const encryptedSecret = aes256GcmEncrypt(input.secretValue, this.encryptionKeyHex);
		const secretFingerprintSha256 = sha256Canonical({ value: input.secretValue }).slice(0, 16);

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				if (this.oauthBrokerSyncFn) {
					await this.oauthBrokerSyncFn(input.provider);
				}
				return 'brokered';
			},
			() => 'local-vault-sealed',
		);

		const cloudEvent = buildCloudEventEnvelope({
			type: 'com.kestrel.r03.credential_vault_oauth_broker.v1',
			source: '/nrj8n/core/credential',
			subject: input.credentialName,
			tenantId: principal.tenantId,
			data: { credentialName: input.credentialName, provider: input.provider },
		});

		const payload: CredentialVaultPayload = {
			credentialName: input.credentialName,
			provider: input.provider,
			oauthScopes: input.oauthScopes,
			encryptedSecret,
			secretFingerprintSha256,
			rotationCount: 1,
			expiresAt: new Date(Date.now() + input.expiresInSeconds * 1000).toISOString(),
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey,
			credentialName: input.credentialName,
			secretFingerprintSha256,
		});

		const { record, deduplicated } = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey,
			status: 'active',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F07',
			entityId: record.id,
			action: deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Date.now() - startMs,
		});

		return { record, deduplicated, degradedFallbackUsed };
	}

	public decryptSecret(record: FeatureStateRow<CredentialVaultPayload>): string {
		return aes256GcmDecrypt(record.payload.encryptedSecret, this.encryptionKeyHex);
	}

	public async list(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<CredentialVaultPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(
		tenantId: string,
		id: string,
	): Promise<FeatureStateRow<CredentialVaultPayload> | null> {
		return this.repo.findById(tenantId, id);
	}

	public async update(
		principal: { tenantId: string; actorId: string },
		id: string,
		rawInput: z.infer<typeof UpdateCredentialVaultSchema>,
	): Promise<FeatureStateRow<CredentialVaultPayload> | null> {
		const startMs = Date.now();
		const input = UpdateCredentialVaultSchema.parse(rawInput);
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) return null;

		const encryptedSecret =
			input.action === 'rotate' && input.newSecretValue
				? aes256GcmEncrypt(input.newSecretValue, this.encryptionKeyHex)
				: existing.payload.encryptedSecret;
		const secretFingerprintSha256 =
			input.action === 'rotate' && input.newSecretValue
				? sha256Canonical({ value: input.newSecretValue }).slice(0, 16)
				: existing.payload.secretFingerprintSha256;

		const nextPayload: CredentialVaultPayload = {
			...existing.payload,
			encryptedSecret,
			secretFingerprintSha256,
			rotationCount:
				input.action === 'rotate'
					? existing.payload.rotationCount + 1
					: existing.payload.rotationCount,
			expiresAt: input.expiresInSeconds
				? new Date(Date.now() + input.expiresInSeconds * 1000).toISOString()
				: existing.payload.expiresAt,
		};

		const auditChecksum = sha256Canonical({
			id,
			tenantId: principal.tenantId,
			action: input.action,
			rotationCount: nextPayload.rotationCount,
			version: input.version + 1,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.action === 'revoke' ? 'revoked' : 'active',
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: 'R03-F07',
			entityId: id,
			action: input.action,
			latencyMs: Date.now() - startMs,
		});

		return updated;
	}

	public async remove(
		principal: { tenantId: string; actorId: string },
		id: string,
	): Promise<boolean> {
		const startMs = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: 'R03-F07',
				entityId: id,
				action: 'delete',
				latencyMs: Date.now() - startMs,
			});
		}
		return deleted;
	}
}
