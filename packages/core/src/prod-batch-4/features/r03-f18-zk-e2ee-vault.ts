import { createHash } from 'node:crypto';
import { z } from 'zod';

import {
	Nrj8nMutationCoordinator,
	PostgresNrj8nOutbox,
	canonicalNrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';

export const ZK_VAULT_EVENT_TYPE =
	'com.kestrel.r03.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1' as const;
const FEATURE_ID = 'R03-F18';
const idSchema = z
	.string()
	.uuid()
	.refine((id) => id === id.toLowerCase());
const versionSchema = z.number().int().min(1).max(2147483646);
const sealedFields = {
	algorithm: z.literal('aes-256-gcm'),
	keyVersion: versionSchema,
	nonceHex: z.string().regex(/^[a-f0-9]{24}$/),
	// Authenticated ciphertext includes the 16-byte GCM tag.
	ciphertextHex: z
		.string()
		.min(34)
		.max(16416)
		.regex(/^(?:[a-f0-9]{2})+$/),
};

export const CreateZkVaultItemSchema = z
	.object({
		vaultId: idSchema,
		...sealedFields,
		keyVersion: z.literal(1),
	})
	.strict();
export const UpdateZkVaultItemSchema = z
	.object({
		version: versionSchema,
		...sealedFields,
	})
	.strict();
const revokeSchema = z.object({ version: versionSchema }).strict();

export class ZkVaultError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'ZkVaultError';
	}
}

export interface ZkVaultPrincipal {
	tenantId: string;
	actorId: string;
}
export type ZkVaultAction = 'create' | 'read' | 'write' | 'revoke';

/** OWN-19: the host supplies authoritative authenticated scope and live R08
 * relationship decisions. Never accept a caller-provided allow or use stale
 * permits if the relationship service is unavailable. */
export interface ZkVaultAuthority {
	authorize(principal: ZkVaultPrincipal, vaultId: string, action: ZkVaultAction): Promise<boolean>;
}

interface VaultRow extends Record<string, unknown> {
	vault_id: string;
	version: number;
	key_version: number;
	status: 'sealed' | 'revoked';
	nonce_hex: string | null;
	ciphertext_hex: string | null;
	ciphertext_sha256: string;
}

function metadata(row: VaultRow) {
	return {
		vaultId: row.vault_id,
		version: row.version,
		keyVersion: row.key_version,
		status: row.status,
		ciphertextSha256: row.ciphertext_sha256,
		algorithm: 'aes-256-gcm' as const,
	};
}

function checksum(input: unknown): string {
	return createHash('sha256').update(canonicalNrj8nJson(input)).digest('hex');
}

function vaultId(value: string): string {
	const parsed = idSchema.safeParse(value);
	if (!parsed.success) throw new ZkVaultError(400, 'INVALID_VAULT', 'Invalid vault identifier.');
	return parsed.data;
}

/** The service has no encryption key, decryption function, plaintext input
 * schema, KMS credentials or fallback key. The client alone creates and opens
 * authenticated ciphertext bound to its trusted tenant, vault and revision.
 * Reads require an independent live relationship decision on every request. */
export class ZkE2eeVaultService {
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authority: ZkVaultAuthority,
	) {}

	private async authorize(p: ZkVaultPrincipal, id: string, action: ZkVaultAction) {
		if (!p.tenantId.trim() || !p.actorId.trim()) {
			throw new ZkVaultError(401, 'VAULT_UNAUTHENTICATED', 'Authenticated scope required.');
		}
		let allowed: boolean;
		try {
			allowed = await this.authority.authorize(p, id, action);
		} catch {
			throw new ZkVaultError(503, 'VAULT_AUTHORITY_UNAVAILABLE', 'Vault access unavailable.');
		}
		if (!Object.is(allowed, true)) {
			throw new ZkVaultError(403, 'VAULT_ACCESS_DENIED', 'Vault access denied.');
		}
	}

	private async row(db: SqlQueryExecutor, p: ZkVaultPrincipal, id: string, lock = false) {
		const table = qualifyNrj8nTable(db, 'nrj8n_sealed_vault_f18');
		const result = await db.query<VaultRow>(
			`SELECT vault_id,version,key_version,status,nonce_hex,ciphertext_hex,ciphertext_sha256
			 FROM ${table} WHERE tenant_id=$1 AND vault_id=$2 ${lock ? 'FOR UPDATE' : ''}`,
			[p.tenantId, id],
		);
		const row = result.rows[0];
		if (!row || row.status === 'revoked') {
			throw new ZkVaultError(404, 'VAULT_NOT_FOUND', 'Vault not found.');
		}
		return row;
	}

	private async reserveNonce(
		db: SqlQueryExecutor,
		p: ZkVaultPrincipal,
		id: string,
		keyVersion: number,
		nonce: string,
	) {
		const table = qualifyNrj8nTable(db, 'nrj8n_sealed_vault_nonces_f18');
		const result = await db.query(
			`INSERT INTO ${table}(tenant_id,vault_id,key_version,nonce_hex)
			 VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING nonce_hex`,
			[p.tenantId, id, keyVersion, nonce],
		);
		if (result.rowCount !== 1) {
			throw new ZkVaultError(409, 'VAULT_NONCE_REUSE', 'Nonce already used for this key version.');
		}
	}

	private async evidence(
		db: SqlQueryExecutor,
		p: ZkVaultPrincipal,
		row: VaultRow,
		action: ZkVaultAction,
		started: number,
	) {
		const data = metadata(row);
		await new PostgresUsageLedgerRepository(db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: FEATURE_ID,
			entityId: row.vault_id,
			action,
			latencyMs: Math.max(0, Date.now() - started),
		});
		await new PostgresNrj8nOutbox(db).enqueue({
			tenantId: p.tenantId,
			eventKey: `f18:${row.vault_id}:${row.version}`,
			topic: ZK_VAULT_EVENT_TYPE,
			payload: { ...data, action },
		});
		return data;
	}

	async create(p: ZkVaultPrincipal, idempotencyKey: string, rawInput: unknown) {
		const started = Date.now();
		const input = CreateZkVaultItemSchema.parse(rawInput);
		await this.authorize(p, input.vaultId, 'create');
		const digest = checksum({ tenantId: p.tenantId, version: 1, ...input });
		const ciphertextSha256 = createHash('sha256')
			.update(Buffer.from(input.ciphertextHex, 'hex'))
			.digest('hex');
		const result = await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f18.create',
				idempotencyKey,
				request: { vaultId: input.vaultId, digest },
			},
			async (db) => {
				await this.authorize(p, input.vaultId, 'create');
				const table = qualifyNrj8nTable(db, 'nrj8n_sealed_vault_f18');
				const result = await db.query<VaultRow>(
					`INSERT INTO ${table}(tenant_id,vault_id,version,key_version,status,nonce_hex,ciphertext_hex,ciphertext_sha256)
				 VALUES($1,$2,1,1,'sealed',$3,$4,$5) ON CONFLICT DO NOTHING
				 RETURNING vault_id,version,key_version,status,nonce_hex,ciphertext_hex,ciphertext_sha256`,
					[p.tenantId, input.vaultId, input.nonceHex, input.ciphertextHex, ciphertextSha256],
				);
				const row = result.rows[0];
				if (!row) throw new ZkVaultError(409, 'VAULT_EXISTS', 'Vault identifier already reserved.');
				await this.reserveNonce(db, p, input.vaultId, 1, input.nonceHex);
				return await this.evidence(db, p, row, 'create', started);
			},
		);
		await this.authorize(p, input.vaultId, 'create');
		return result;
	}

	async getById(p: ZkVaultPrincipal, id: string) {
		const started = Date.now();
		vaultId(id);
		await this.authorize(p, id, 'read');
		const row = await this.row(this.db, p, id);
		if (
			!row.ciphertext_hex ||
			!row.nonce_hex ||
			createHash('sha256').update(Buffer.from(row.ciphertext_hex, 'hex')).digest('hex') !==
				row.ciphertext_sha256
		)
			throw new ZkVaultError(503, 'VAULT_INTEGRITY', 'Stored ciphertext unavailable.');
		await new PostgresUsageLedgerRepository(this.db).append({
			tenantId: p.tenantId,
			actorId: p.actorId,
			featureId: FEATURE_ID,
			entityId: id,
			action: 'read',
			latencyMs: Math.max(0, Date.now() - started),
		});
		await this.authorize(p, id, 'read');
		return { ...metadata(row), nonceHex: row.nonce_hex, ciphertextHex: row.ciphertext_hex };
	}

	async update(p: ZkVaultPrincipal, id: string, idempotencyKey: string, rawInput: unknown) {
		const started = Date.now();
		vaultId(id);
		const input = UpdateZkVaultItemSchema.parse(rawInput);
		await this.authorize(p, id, 'write');
		const digest = checksum({ tenantId: p.tenantId, vaultId: id, ...input });
		const ciphertextSha256 = createHash('sha256')
			.update(Buffer.from(input.ciphertextHex, 'hex'))
			.digest('hex');
		const result = await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f18.update',
				idempotencyKey,
				request: { vaultId: id, digest },
			},
			async (db) => {
				await this.authorize(p, id, 'write');
				const current = await this.row(db, p, id, true);
				if (
					current.version !== input.version ||
					input.keyVersion < current.key_version ||
					input.keyVersion > current.key_version + 1
				) {
					throw new ZkVaultError(
						409,
						'VAULT_VERSION_CONFLICT',
						'Vault revision or key version conflict.',
					);
				}
				await this.reserveNonce(db, p, id, input.keyVersion, input.nonceHex);
				const table = qualifyNrj8nTable(db, 'nrj8n_sealed_vault_f18');
				const result = await db.query<VaultRow>(
					`UPDATE ${table} SET version=version+1,key_version=$4,nonce_hex=$5,ciphertext_hex=$6,ciphertext_sha256=$7
				 WHERE tenant_id=$1 AND vault_id=$2 AND version=$3 AND status='sealed'
				 RETURNING vault_id,version,key_version,status,nonce_hex,ciphertext_hex,ciphertext_sha256`,
					[
						p.tenantId,
						id,
						input.version,
						input.keyVersion,
						input.nonceHex,
						input.ciphertextHex,
						ciphertextSha256,
					],
				);
				const row = result.rows[0];
				if (!row) throw new ZkVaultError(409, 'VAULT_VERSION_CONFLICT', 'Vault revision conflict.');
				return await this.evidence(db, p, row, 'write', started);
			},
		);
		await this.authorize(p, id, 'write');
		return result;
	}

	async remove(p: ZkVaultPrincipal, id: string, idempotencyKey: string, rawInput: unknown) {
		const started = Date.now();
		vaultId(id);
		const input = revokeSchema.parse(rawInput);
		await this.authorize(p, id, 'revoke');
		const result = await this.coordinator.execute(
			{
				tenantId: p.tenantId,
				actorId: p.actorId,
				operation: 'f18.revoke',
				idempotencyKey,
				request: { vaultId: id, version: input.version },
			},
			async (db) => {
				await this.authorize(p, id, 'revoke');
				const table = qualifyNrj8nTable(db, 'nrj8n_sealed_vault_f18');
				const result = await db.query<VaultRow>(
					`UPDATE ${table} SET version=version+1,status='revoked',nonce_hex=NULL,ciphertext_hex=NULL
				 WHERE tenant_id=$1 AND vault_id=$2 AND version=$3 AND status='sealed'
				 RETURNING vault_id,version,key_version,status,nonce_hex,ciphertext_hex,ciphertext_sha256`,
					[p.tenantId, id, input.version],
				);
				const row = result.rows[0];
				if (!row)
					throw new ZkVaultError(
						409,
						'VAULT_VERSION_CONFLICT',
						'Vault missing or revision conflict.',
					);
				return await this.evidence(db, p, row, 'revoke', started);
			},
		);
		await this.authorize(p, id, 'revoke');
		return result;
	}
}
