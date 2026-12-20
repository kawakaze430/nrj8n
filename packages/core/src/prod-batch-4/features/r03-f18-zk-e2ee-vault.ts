import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { z } from 'zod';
import type {
	FeatureStateRow,
	PostgresUsageLedgerRepository,
} from '../../prod-batch-1/db/postgres-repository';
import {
	buildCloudEventEnvelope,
	type CloudEventEnvelope,
	SlidingWindowCircuitBreaker,
	sha256Canonical,
} from '../../prod-batch-1/shared/resilience-and-crypto';
import type { PostgresBatch4FeatureRepository } from '../db/batch4-postgres-repository';

export const ZK_VAULT_EVENT_TYPE =
	'com.kestrel.r03.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1' as const;

const FEATURE_ID = 'R03-F18' as const;
const EVENT_SOURCE = '/prod-batch-4/r03-f18-zk-e2ee-vault' as const;
const AES_256_KEY_HEX_REGEX = /^[0-9a-fA-F]{64}$/;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_AUTH_TAG_BYTES = 16;

export const CreateZkVaultItemSchema = z.object({
	vaultName: z.string().trim().min(2).max(128),
	keyVersion: z.number().int().min(1).default(1),
	plaintextSecret: z.string().min(1).max(8192),
	aadContext: z.string().trim().min(1).max(256).default('nrj8n-r08-zk'),
});

export const UpdateZkVaultItemSchema = z.object({
	version: z.number().int().min(1),
	status: z.enum(['sealed', 'rotating', 'revoked']),
	plaintextSecret: z.string().min(1).max(8192).optional(),
	keyVersion: z.number().int().min(1).optional(),
});

export class ZkVaultError extends Error {
	public readonly statusCode: number;
	public readonly code: string;

	constructor(statusCode: number, code: string, message: string) {
		super(message);
		this.name = 'ZkVaultError';
		this.statusCode = statusCode;
		this.code = code;
	}
}

export interface ZkVaultPayload {
	readonly vaultName: string;
	readonly keyVersion: number;
	readonly algorithm: 'aes-256-gcm';
	readonly ivHex: string;
	readonly authTagHex: string;
	readonly ciphertextHex: string;
	readonly aadContext: string;
	readonly ciphertextSha256: string;
	readonly cloudEvent: CloudEventEnvelope<Record<string, unknown>>;
	readonly degradedFallbackUsed: boolean;
}

export interface ZkVaultPrincipal {
	readonly tenantId: string;
	readonly actorId: string;
}

export interface ZkE2eeVaultServiceOptions {
	readonly encryptionKeyHex: string;
	readonly circuitBreaker?: SlidingWindowCircuitBreaker;
	readonly kmsSyncFn?: (vaultName: string, keyVersion: number) => Promise<void>;
}

function parseEncryptionKey(keyHex: string): Buffer {
	if (!AES_256_KEY_HEX_REGEX.test(keyHex)) {
		throw new ZkVaultError(
			500,
			'INVALID_ENCRYPTION_KEY',
			'Encryption key must be a 64-character hex string (32 bytes).',
		);
	}
	return Buffer.from(keyHex, 'hex');
}

export function encryptAes256Gcm(
	plaintext: string,
	keyHex: string,
	aad: string,
): { ivHex: string; authTagHex: string; ciphertextHex: string } {
	const key = parseEncryptionKey(keyHex);
	const iv = randomBytes(AES_GCM_IV_BYTES);
	const cipher = createCipheriv('aes-256-gcm', key, iv);
	cipher.setAAD(Buffer.from(aad, 'utf8'));
	const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
	const authTag = cipher.getAuthTag();
	return {
		ivHex: iv.toString('hex'),
		authTagHex: authTag.toString('hex'),
		ciphertextHex: encrypted.toString('hex'),
	};
}

export function decryptAes256Gcm(
	params: { ivHex: string; authTagHex: string; ciphertextHex: string; aad: string },
	keyHex: string,
): string {
	const key = parseEncryptionKey(keyHex);
	const iv = Buffer.from(params.ivHex, 'hex');
	if (iv.length !== AES_GCM_IV_BYTES) {
		throw new ZkVaultError(
			400,
			'INVALID_IV',
			'AES-256-GCM IV must be 12 bytes (24 hex characters).',
		);
	}
	const authTag = Buffer.from(params.authTagHex, 'hex');
	if (authTag.length !== AES_GCM_AUTH_TAG_BYTES) {
		throw new ZkVaultError(
			400,
			'INVALID_AUTH_TAG',
			'AES-256-GCM authentication tag must be 16 bytes (32 hex characters).',
		);
	}
	try {
		const decipher = createDecipheriv('aes-256-gcm', key, iv);
		decipher.setAAD(Buffer.from(params.aad, 'utf8'));
		decipher.setAuthTag(authTag);
		const decrypted = Buffer.concat([
			decipher.update(Buffer.from(params.ciphertextHex, 'hex')),
			decipher.final(),
		]);
		return decrypted.toString('utf8');
	} catch {
		throw new ZkVaultError(
			400,
			'DECRYPTION_FAILED',
			'Failed to authenticate or decrypt AES-256-GCM vault ciphertext.',
		);
	}
}

export class ZkE2eeVaultService {
	private readonly repo: PostgresBatch4FeatureRepository<ZkVaultPayload>;
	private readonly ledger: PostgresUsageLedgerRepository;
	private readonly encryptionKeyHex: string;
	private readonly circuitBreaker: SlidingWindowCircuitBreaker;
	private readonly kmsSyncFn: (vaultName: string, keyVersion: number) => Promise<void>;

	constructor(
		repo: PostgresBatch4FeatureRepository<ZkVaultPayload>,
		ledger: PostgresUsageLedgerRepository,
		options: ZkE2eeVaultServiceOptions,
	) {
		parseEncryptionKey(options.encryptionKeyHex);
		this.repo = repo;
		this.ledger = ledger;
		this.encryptionKeyHex = options.encryptionKeyHex;
		this.circuitBreaker = options.circuitBreaker ?? new SlidingWindowCircuitBreaker();
		this.kmsSyncFn = options.kmsSyncFn ?? (async () => undefined);
	}

	public async create(
		principal: ZkVaultPrincipal,
		idempotencyKey: string,
		rawInput: unknown,
	): Promise<{ record: FeatureStateRow<ZkVaultPayload>; deduplicated: boolean }> {
		const startedAt = Date.now();
		const cleanIdempotencyKey = idempotencyKey.trim();
		if (cleanIdempotencyKey.length < 4) {
			throw new ZkVaultError(
				400,
				'INVALID_IDEMPOTENCY_KEY',
				'Idempotency key must be at least 4 characters.',
			);
		}

		const parsed = CreateZkVaultItemSchema.safeParse(rawInput);
		if (!parsed.success) {
			throw new ZkVaultError(
				400,
				'VALIDATION_ERROR',
				parsed.error.issues.map((issue) => issue.message).join('; '),
			);
		}

		const input = parsed.data;
		const encrypted = encryptAes256Gcm(
			input.plaintextSecret,
			this.encryptionKeyHex,
			input.aadContext,
		);
		const ciphertextSha256 = sha256Canonical({
			ivHex: encrypted.ivHex,
			authTagHex: encrypted.authTagHex,
			ciphertextHex: encrypted.ciphertextHex,
			aadContext: input.aadContext,
		});

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				await this.kmsSyncFn(input.vaultName, input.keyVersion);
				return true;
			},
			() => false,
		);

		const cloudEvent = buildCloudEventEnvelope<Record<string, unknown>>({
			type: ZK_VAULT_EVENT_TYPE,
			source: EVENT_SOURCE,
			subject: `vault:${input.vaultName}`,
			tenantId: principal.tenantId,
			data: {
				action: 'create',
				vaultName: input.vaultName,
				keyVersion: input.keyVersion,
				algorithm: 'aes-256-gcm',
				aadContext: input.aadContext,
				ciphertextSha256,
				degradedFallbackUsed,
			},
		});

		const payload: ZkVaultPayload = {
			vaultName: input.vaultName,
			keyVersion: input.keyVersion,
			algorithm: 'aes-256-gcm',
			ivHex: encrypted.ivHex,
			authTagHex: encrypted.authTagHex,
			ciphertextHex: encrypted.ciphertextHex,
			aadContext: input.aadContext,
			ciphertextSha256,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			idempotencyKey: cleanIdempotencyKey,
			status: 'sealed',
			payload,
		});

		const created = await this.repo.createIdempotent({
			tenantId: principal.tenantId,
			idempotencyKey: cleanIdempotencyKey,
			status: 'sealed',
			payload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: FEATURE_ID,
			entityId: created.record.id,
			action: created.deduplicated ? 'create_deduplicated' : 'create',
			latencyMs: Date.now() - startedAt,
		});

		return created;
	}

	public async list(
		tenantId: string,
		limit?: number,
		offset?: number,
	): Promise<readonly FeatureStateRow<ZkVaultPayload>[]> {
		return this.repo.listByTenant(tenantId, limit, offset);
	}

	public async getById(tenantId: string, id: string): Promise<FeatureStateRow<ZkVaultPayload>> {
		const record = await this.repo.findById(tenantId, id);
		if (!record) {
			throw new ZkVaultError(404, 'NOT_FOUND', `ZK vault item ${id} not found.`);
		}
		return record;
	}

	public async update(
		principal: ZkVaultPrincipal,
		id: string,
		rawInput: unknown,
	): Promise<FeatureStateRow<ZkVaultPayload>> {
		const startedAt = Date.now();
		const parsed = UpdateZkVaultItemSchema.safeParse(rawInput);
		if (!parsed.success) {
			throw new ZkVaultError(
				400,
				'VALIDATION_ERROR',
				parsed.error.issues.map((issue) => issue.message).join('; '),
			);
		}

		const input = parsed.data;
		const existing = await this.repo.findById(principal.tenantId, id);
		if (!existing) {
			throw new ZkVaultError(404, 'NOT_FOUND', `ZK vault item ${id} not found.`);
		}

		const nextKeyVersion = input.keyVersion ?? existing.payload.keyVersion;
		const aadContext = existing.payload.aadContext;

		let ivHex = existing.payload.ivHex;
		let authTagHex = existing.payload.authTagHex;
		let ciphertextHex = existing.payload.ciphertextHex;
		let ciphertextSha256 = existing.payload.ciphertextSha256;

		if (input.plaintextSecret !== undefined) {
			const reencrypted = encryptAes256Gcm(
				input.plaintextSecret,
				this.encryptionKeyHex,
				aadContext,
			);
			ivHex = reencrypted.ivHex;
			authTagHex = reencrypted.authTagHex;
			ciphertextHex = reencrypted.ciphertextHex;
			ciphertextSha256 = sha256Canonical({
				ivHex,
				authTagHex,
				ciphertextHex,
				aadContext,
			});
		}

		const { degradedFallbackUsed } = await this.circuitBreaker.execute(
			async () => {
				await this.kmsSyncFn(existing.payload.vaultName, nextKeyVersion);
				return true;
			},
			() => false,
		);

		const cloudEvent = buildCloudEventEnvelope<Record<string, unknown>>({
			type: ZK_VAULT_EVENT_TYPE,
			source: EVENT_SOURCE,
			subject: `vault:${existing.payload.vaultName}`,
			tenantId: principal.tenantId,
			data: {
				action: 'update',
				vaultName: existing.payload.vaultName,
				keyVersion: nextKeyVersion,
				status: input.status,
				algorithm: 'aes-256-gcm',
				aadContext,
				ciphertextSha256,
				degradedFallbackUsed,
			},
		});

		const nextPayload: ZkVaultPayload = {
			vaultName: existing.payload.vaultName,
			keyVersion: nextKeyVersion,
			algorithm: 'aes-256-gcm',
			ivHex,
			authTagHex,
			ciphertextHex,
			aadContext,
			ciphertextSha256,
			cloudEvent,
			degradedFallbackUsed,
		};

		const auditChecksum = sha256Canonical({
			tenantId: principal.tenantId,
			id,
			version: input.version + 1,
			status: input.status,
			payload: nextPayload,
		});

		const updated = await this.repo.updateWithOptimisticLock({
			tenantId: principal.tenantId,
			id,
			expectedVersion: input.version,
			status: input.status,
			payload: nextPayload,
			auditChecksum,
		});

		await this.ledger.append({
			tenantId: principal.tenantId,
			actorId: principal.actorId,
			featureId: FEATURE_ID,
			entityId: updated.id,
			action: 'update',
			latencyMs: Date.now() - startedAt,
		});

		return updated;
	}

	public async remove(principal: ZkVaultPrincipal, id: string): Promise<boolean> {
		const startedAt = Date.now();
		const deleted = await this.repo.deleteById(principal.tenantId, id);
		if (deleted) {
			await this.ledger.append({
				tenantId: principal.tenantId,
				actorId: principal.actorId,
				featureId: FEATURE_ID,
				entityId: id,
				action: 'delete',
				latencyMs: Date.now() - startedAt,
			});
		}
		return deleted;
	}
}
