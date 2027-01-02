import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';

import {
	canonicalNrj8nJson,
	type Nrj8nMutationCoordinator,
	type Nrj8nJson,
} from '../../prod-batch-1/db/nrj8n-mutation';
import {
	PostgresUsageLedgerRepository,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import {
	credentialRequestDigest,
	openCredential,
	sealCredential,
	type VaultEnvelope,
	type VaultKey,
} from './r03-f07-vault-envelope';

const SecretSchema = z
	.string()
	.min(1)
	.max(8192)
	.refine((value) => Buffer.byteLength(value, 'utf8') <= 8192);
const ExpirationSchema = z.number().int().min(60).max(31_536_000);
export const CreateCredentialVaultSchema = z
	.object({
		credentialName: z.string().trim().min(1).max(200),
		provider: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9:_-]{0,119}$/),
		secretValue: SecretSchema,
		oauthScopes: z
			.array(z.string().min(1).max(256))
			.max(100)
			.default([])
			.refine((scopes) => new Set(scopes).size === scopes.length),
		expiresInSeconds: ExpirationSchema.default(3600),
	})
	.strict();

export const UpdateCredentialVaultSchema = z.discriminatedUnion('action', [
	z
		.object({
			action: z.literal('rotate'),
			version: z.number().int().min(1).max(2_147_483_646),
			newSecretValue: SecretSchema,
			expiresInSeconds: ExpirationSchema,
		})
		.strict(),
	z
		.object({ action: z.literal('revoke'), version: z.number().int().min(1).max(2_147_483_646) })
		.strict(),
]);

export type VaultPrincipal = { tenantId: string; actorId: string };
type Principal = VaultPrincipal;
export type VaultAction = 'create' | 'read' | 'rotate' | 'revoke' | 'use';
export type VaultAuthorizer = (
	principal: Principal,
	provider: string,
	credentialId: string | null,
	action: VaultAction,
) => Promise<boolean>;
export interface VaultKeyProvider {
	activeKey(tenantId: string): Promise<VaultKey>;
	resolveKey(tenantId: string, keyId: string): Promise<VaultKey | null>;
}
export interface CredentialVaultPayload {
	credentialName: string;
	provider: string;
	oauthScopes: string[];
	expiresAt: string;
	revision: number;
	envelope: VaultEnvelope | null;
}
interface VaultRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	status: 'active' | 'revoked';
	version: number;
	audit_checksum: string;
	payload_json: CredentialVaultPayload;
}

export class CredentialVaultError extends Error {
	constructor(
		readonly statusCode: number,
		readonly code: string,
		message: string,
	) {
		super(message);
		this.name = 'CredentialVaultError';
	}
}
const table = (db: SqlQueryExecutor) => qualifyNrj8nTable(db, 'nrj8n_core_f07_state_f07');
const checksum = (payload: unknown) =>
	createHash('sha256').update(canonicalNrj8nJson(payload)).digest('hex');

function assertVaultRow(row: VaultRow) {
	if (
		!Number.isSafeInteger(row.version) ||
		row.version < 1 ||
		row.payload_json.revision !== row.version ||
		row.audit_checksum !==
			checksum({
				tenantId: row.tenant_id,
				id: row.id,
				payload: row.payload_json,
				status: row.status,
				version: row.version,
			})
	) {
		throw new CredentialVaultError(
			503,
			'VAULT_STATE_INVALID',
			'Credential state integrity check failed.',
		);
	}
}

function metadata(row: VaultRow) {
	assertVaultRow(row);
	return {
		id: row.id,
		status: row.status,
		version: row.version,
		credentialName: row.payload_json.credentialName,
		provider: row.payload_json.provider,
		oauthScopes: row.payload_json.oauthScopes,
		expiresAt: row.payload_json.expiresAt,
		revision: row.payload_json.revision,
	};
}
async function readRow(db: SqlQueryExecutor, tenantId: string, id: string, lock = false) {
	const result = await db.query<VaultRow>(
		`SELECT id,tenant_id,status,version,payload_json,audit_checksum FROM ${table(db)} WHERE tenant_id=$1 AND id=$2${lock ? ' FOR UPDATE' : ''}`,
		[tenantId, id],
	);
	const row = result.rows[0];
	if (row) assertVaultRow(row);
	return row ?? null;
}
async function audit(db: SqlQueryExecutor, p: Principal, id: string, action: string) {
	await new PostgresUsageLedgerRepository(db).append({
		...p,
		featureId: 'R03-F07',
		entityId: id,
		action,
		latencyMs: 0,
	});
}

/** Vault metadata is the only public DTO. The production host must bind
 * authorizer and tenant/version-scoped key provider; no default shared key. */
export class CredentialVaultService {
	private readonly requestKey: Buffer;
	constructor(
		private readonly db: SqlQueryExecutor,
		private readonly coordinator: Nrj8nMutationCoordinator,
		private readonly authorize: VaultAuthorizer,
		private readonly keys: VaultKeyProvider,
		requestKey: Buffer,
	) {
		if (!Buffer.isBuffer(requestKey) || requestKey.length !== 32)
			throw new Error('Vault request key must be a separate persistent HMAC key.');
		this.requestKey = Buffer.from(requestKey);
	}

	private async requireAccess(
		p: Principal,
		provider: string,
		id: string | null,
		action: VaultAction,
	) {
		if (
			!p.tenantId ||
			!p.actorId ||
			!Object.is(await this.authorize(p, provider, id, action), true)
		)
			throw new CredentialVaultError(403, 'VAULT_ACCESS_DENIED', 'Credential access denied.');
	}

	async create(p: Principal, idempotencyKey: string, raw: unknown) {
		const { secretValue, ...input } = CreateCredentialVaultSchema.parse(raw);
		await this.requireAccess(p, input.provider, null, 'create');
		const secret = Buffer.from(secretValue, 'utf8');
		try {
			const digest = credentialRequestDigest(
				secret,
				p.tenantId,
				p.actorId,
				'create',
				this.requestKey,
			);
			const id = randomUUID(),
				revision = 1;
			const key = await this.keys.activeKey(p.tenantId);
			await this.requireAccess(p, input.provider, null, 'create');
			const envelope = sealCredential(
				secret,
				{ tenantId: p.tenantId, credentialId: id, provider: input.provider, revision },
				key,
			);
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f07.create',
					idempotencyKey,
					request: { ...input, secretRequestDigest: digest },
				},
				async (db) => {
					const payload: CredentialVaultPayload = {
						credentialName: input.credentialName,
						provider: input.provider,
						oauthScopes: input.oauthScopes,
						expiresAt: new Date(Date.now() + input.expiresInSeconds * 1000).toISOString(),
						revision,
						envelope,
					};
					const inserted = await db.query<VaultRow>(
						`INSERT INTO ${table(db)}(id,tenant_id,idempotency_key,status,payload_json,audit_checksum)
					 VALUES($1,$2,$3,'active',$4::jsonb,$5) RETURNING id,tenant_id,status,version,payload_json,audit_checksum`,
						[
							id,
							p.tenantId,
							id,
							canonicalNrj8nJson(payload),
							checksum({ tenantId: p.tenantId, id, payload, status: 'active', version: 1 }),
						],
					);
					if (!inserted.rows[0]) throw new Error('Vault insert did not return state.');
					await audit(db, p, id, 'credential_created');
					return metadata(inserted.rows[0]);
				},
			);
		} finally {
			secret.fill(0);
		}
	}

	async getById(p: Principal, id: string) {
		const row = await readRow(this.db, p.tenantId, id);
		if (!row) return null;
		await this.requireAccess(p, row.payload_json.provider, id, 'read');
		return metadata(row);
	}

	async list(p: Principal, limit = 50, offset = 0) {
		if (!p.tenantId || !p.actorId)
			throw new CredentialVaultError(403, 'VAULT_ACCESS_DENIED', 'Credential access denied.');
		if (
			!Number.isSafeInteger(limit) ||
			limit < 1 ||
			limit > 200 ||
			!Number.isSafeInteger(offset) ||
			offset < 0
		)
			throw new CredentialVaultError(400, 'VAULT_PAGE_INVALID', 'Invalid page.');
		const { rows } = await this.db.query<VaultRow>(
			`SELECT id,tenant_id,status,version,payload_json,audit_checksum FROM ${table(this.db)}
			WHERE tenant_id=$1 ORDER BY updated_at DESC,id LIMIT $2 OFFSET $3`,
			[p.tenantId, limit, offset],
		);
		const permitted = await Promise.all(
			rows.map(async (row) => ({
				row,
				allowed: await this.authorize(p, row.payload_json.provider, row.id, 'read'),
			})),
		);
		return permitted
			.filter((item) => Object.is(item.allowed, true))
			.map((item) => metadata(item.row));
	}

	async update(p: Principal, id: string, idempotencyKey: string, raw: unknown) {
		const input = UpdateCredentialVaultSchema.parse(raw);
		const visible = await readRow(this.db, p.tenantId, id);
		if (!visible) return null;
		await this.requireAccess(p, visible.payload_json.provider, id, input.action);
		const secret = input.action === 'rotate' ? Buffer.from(input.newSecretValue, 'utf8') : null;
		try {
			const request: Nrj8nJson =
				input.action === 'rotate' && secret
					? {
							id,
							action: input.action,
							version: input.version,
							expiresInSeconds: input.expiresInSeconds,
							secretRequestDigest: credentialRequestDigest(
								secret,
								p.tenantId,
								p.actorId,
								'rotate',
								this.requestKey,
							),
						}
					: { id, action: input.action, version: input.version };
			// Resolve the active KEK outside the mutation callback; the DB callback does
			// not call external systems or store plaintext.
			const key = secret ? await this.keys.activeKey(p.tenantId) : null;
			await this.requireAccess(p, visible.payload_json.provider, id, input.action);
			return await this.coordinator.execute(
				{
					...p,
					operation: 'f07.update',
					idempotencyKey,
					request,
				},
				async (db) => {
					const row = await readRow(db, p.tenantId, id, true);
					if (!row || row.version !== input.version)
						throw new CredentialVaultError(409, 'VERSION_CONFLICT', 'Credential version changed.');
					if (row.status !== 'active')
						throw new CredentialVaultError(
							409,
							'VAULT_REVOKED',
							'Revoked credential cannot be restored.',
						);
					const revision = row.payload_json.revision + 1;
					let payload: CredentialVaultPayload;
					let status: VaultRow['status'];
					if (input.action === 'rotate' && secret && key) {
						payload = {
							...row.payload_json,
							revision,
							expiresAt: new Date(Date.now() + input.expiresInSeconds * 1000).toISOString(),
							envelope: sealCredential(
								secret,
								{
									tenantId: p.tenantId,
									credentialId: id,
									provider: row.payload_json.provider,
									revision,
								},
								key,
							),
						};
						status = 'active';
					} else if (input.action === 'revoke') {
						payload = { ...row.payload_json, revision, envelope: null };
						status = 'revoked';
					} else throw new Error('Credential rotation key unavailable.');
					const updated = await db.query<VaultRow>(
						`UPDATE ${table(db)} SET status=$3,payload_json=$4::jsonb,audit_checksum=$5,version=version+1,updated_at=clock_timestamp()
					 WHERE tenant_id=$1 AND id=$2 AND version=$6 RETURNING id,tenant_id,status,version,payload_json,audit_checksum`,
						[
							p.tenantId,
							id,
							status,
							canonicalNrj8nJson(payload),
							checksum({ tenantId: p.tenantId, id, payload, status, version: row.version + 1 }),
							row.version,
						],
					);
					if (!updated.rows[0])
						throw new CredentialVaultError(409, 'VERSION_CONFLICT', 'Credential version changed.');
					await audit(
						db,
						p,
						id,
						input.action === 'rotate' ? 'credential_rotated' : 'credential_revoked',
					);
					return metadata(updated.rows[0]);
				},
			);
		} finally {
			secret?.fill(0);
		}
	}

	/** Internal worker-only access: this method must never be mounted as an
	 * HTTP route or serialized. The caller owns the returned buffer and must
	 * wipe it after use. Revocation cannot recall secrets already issued. */
	async resolveSecretForWorker(p: Principal, id: string): Promise<Buffer> {
		const row = await readRow(this.db, p.tenantId, id);
		if (
			!row ||
			row.status !== 'active' ||
			!row.payload_json.envelope ||
			!(Date.parse(row.payload_json.expiresAt) > Date.now())
		) {
			throw new CredentialVaultError(404, 'VAULT_UNAVAILABLE', 'Credential unavailable.');
		}
		const { provider, revision, envelope } = row.payload_json;
		await this.requireAccess(p, provider, id, 'use');
		const key = await this.keys.resolveKey(p.tenantId, envelope.keyId);
		if (!key)
			throw new CredentialVaultError(503, 'VAULT_KEY_UNAVAILABLE', 'Credential key unavailable.');
		// Re-check version and authorization after the external key lookup.
		const current = await readRow(this.db, p.tenantId, id);
		if (
			!current ||
			current.version !== row.version ||
			current.status !== 'active' ||
			!(Date.parse(current.payload_json.expiresAt) > Date.now())
		) {
			throw new CredentialVaultError(409, 'VAULT_CHANGED', 'Credential changed.');
		}
		await this.requireAccess(p, provider, id, 'use');
		await audit(this.db, p, id, 'credential_access_authorized');
		const latest = await readRow(this.db, p.tenantId, id);
		if (
			!latest ||
			latest.version !== row.version ||
			latest.status !== 'active' ||
			!(Date.parse(latest.payload_json.expiresAt) > Date.now())
		) {
			throw new CredentialVaultError(409, 'VAULT_CHANGED', 'Credential changed.');
		}
		try {
			return openCredential(
				envelope,
				{ tenantId: p.tenantId, credentialId: id, provider, revision },
				key,
			);
		} catch {
			throw new CredentialVaultError(
				503,
				'VAULT_AUTHENTICATION_FAILED',
				'Credential could not be authenticated.',
			);
		}
	}
}

export { sealCredential, openCredential, credentialRequestDigest };
export type { VaultEnvelope, VaultKey };
