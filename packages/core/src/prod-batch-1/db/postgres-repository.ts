import { randomUUID } from 'node:crypto';
import type {
	ApiKeyLookupRepository,
	ApiKeyRecord,
	TenantMembershipRecord,
	TenantMembershipRepository,
} from '../../security/nrj8n-auth-guard';
import { sha256Canonical } from '../shared/resilience-and-crypto';

/**
 * Parameterized PostgreSQL query executor interface compatible with pg.Pool / TypeORM QueryRunner.
 * Zero volatile in-memory Map adapters in production code.
 */
export interface SqlQueryResult<TRow extends Record<string, unknown> = Record<string, unknown>> {
	readonly rows: readonly TRow[];
	readonly rowCount: number;
}

export interface SqlQueryExecutor {
	query<TRow extends Record<string, unknown> = Record<string, unknown>>(
		sql: string,
		params?: readonly unknown[],
	): Promise<SqlQueryResult<TRow>>;
}

export type Batch1TableName =
	| 'nrj8n_core_f01_state_f01'
	| 'nrj8n_core_f02_state_f02'
	| 'nrj8n_core_f03_state_f03'
	| 'nrj8n_core_f04_state_f04'
	| 'nrj8n_core_f05_state_f05';

const ALLOWED_TABLES: ReadonlySet<Batch1TableName> = new Set([
	'nrj8n_core_f01_state_f01',
	'nrj8n_core_f02_state_f02',
	'nrj8n_core_f03_state_f03',
	'nrj8n_core_f04_state_f04',
	'nrj8n_core_f05_state_f05',
]);

export interface FeatureStateRow<TPayload = Record<string, unknown>> {
	readonly id: string;
	readonly tenantId: string;
	readonly idempotencyKey: string;
	readonly status: string;
	readonly payload: TPayload;
	readonly auditChecksum: string;
	readonly version: number;
	readonly createdAt: string;
	readonly updatedAt: string;
}

export class OptimisticLockError extends Error {
	public readonly statusCode = 409 as const;
	public readonly code = 'VERSION_CONFLICT' as const;

	constructor(entityId: string, expectedVersion: number) {
		super(`Optimistic lock conflict for ${entityId} at expected version ${expectedVersion}.`);
		this.name = 'OptimisticLockError';
	}
}

interface RawFeatureStateDbRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	idempotency_key: string;
	status: string;
	payload_json: unknown;
	audit_checksum: string;
	version: number;
	created_at: string | Date;
	updated_at: string | Date;
}

function mapFeatureRow<TPayload>(row: RawFeatureStateDbRow): FeatureStateRow<TPayload> {
	const payload =
		typeof row.payload_json === 'string'
			? (JSON.parse(row.payload_json) as TPayload)
			: (row.payload_json as TPayload);
	return {
		id: row.id,
		tenantId: row.tenant_id,
		idempotencyKey: row.idempotency_key,
		status: row.status,
		payload,
		auditChecksum: row.audit_checksum,
		version: Number(row.version),
		createdAt:
			row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
		updatedAt:
			row.updated_at instanceof Date ? row.updated_at.toISOString() : String(row.updated_at),
	};
}

export class PostgresFeatureStateRepository<TPayload = Record<string, unknown>> {
	private readonly tableName: Batch1TableName;
	private readonly db: SqlQueryExecutor;

	constructor(db: SqlQueryExecutor, tableName: Batch1TableName) {
		if (!ALLOWED_TABLES.has(tableName)) {
			throw new Error(`Disallowed table name: ${String(tableName)}`);
		}
		this.db = db;
		this.tableName = tableName;
	}

	public async createIdempotent(params: {
		tenantId: string;
		idempotencyKey: string;
		status: string;
		payload: TPayload;
		auditChecksum: string;
	}): Promise<{ record: FeatureStateRow<TPayload>; deduplicated: boolean }> {
		const existing = await this.findByIdempotencyKey(params.tenantId, params.idempotencyKey);
		if (existing) {
			return { record: existing, deduplicated: true };
		}

		const id = randomUUID();
		const nowIso = new Date().toISOString();
		const sql = `
			INSERT INTO ${this.tableName}
				(id, tenant_id, idempotency_key, status, payload_json, audit_checksum, version, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5::jsonb, $6, 1, $7, $7)
			ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
			RETURNING id, tenant_id, idempotency_key, status, payload_json, audit_checksum, version, created_at, updated_at
		`;
		const result = await this.db.query<RawFeatureStateDbRow>(sql, [
			id,
			params.tenantId,
			params.idempotencyKey,
			params.status,
			JSON.stringify(params.payload),
			params.auditChecksum,
			nowIso,
		]);

		if (result.rows.length === 0) {
			const raced = await this.findByIdempotencyKey(params.tenantId, params.idempotencyKey);
			if (!raced) {
				throw new Error('Failed to insert or retrieve idempotent feature state row.');
			}
			return { record: raced, deduplicated: true };
		}

		return { record: mapFeatureRow<TPayload>(result.rows[0]), deduplicated: false };
	}

	public async findByIdempotencyKey(
		tenantId: string,
		idempotencyKey: string,
	): Promise<FeatureStateRow<TPayload> | null> {
		const sql = `
			SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, version, created_at, updated_at
			FROM ${this.tableName}
			WHERE tenant_id = $1 AND idempotency_key = $2
			LIMIT 1
		`;
		const result = await this.db.query<RawFeatureStateDbRow>(sql, [tenantId, idempotencyKey]);
		return result.rows[0] ? mapFeatureRow<TPayload>(result.rows[0]) : null;
	}

	public async findById(tenantId: string, id: string): Promise<FeatureStateRow<TPayload> | null> {
		const sql = `
			SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, version, created_at, updated_at
			FROM ${this.tableName}
			WHERE tenant_id = $1 AND id = $2
			LIMIT 1
		`;
		const result = await this.db.query<RawFeatureStateDbRow>(sql, [tenantId, id]);
		return result.rows[0] ? mapFeatureRow<TPayload>(result.rows[0]) : null;
	}

	public async listByTenant(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<readonly FeatureStateRow<TPayload>[]> {
		const safeLimit = Math.min(Math.max(1, limit), 200);
		const safeOffset = Math.max(0, offset);
		const sql = `
			SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, version, created_at, updated_at
			FROM ${this.tableName}
			WHERE tenant_id = $1
			ORDER BY updated_at DESC
			LIMIT $2 OFFSET $3
		`;
		const result = await this.db.query<RawFeatureStateDbRow>(sql, [
			tenantId,
			safeLimit,
			safeOffset,
		]);
		return result.rows.map((r) => mapFeatureRow<TPayload>(r));
	}

	public async updateWithOptimisticLock(params: {
		tenantId: string;
		id: string;
		expectedVersion: number;
		status: string;
		payload: TPayload;
		auditChecksum: string;
	}): Promise<FeatureStateRow<TPayload>> {
		const nowIso = new Date().toISOString();
		const sql = `
			UPDATE ${this.tableName}
			SET status = $1,
				payload_json = $2::jsonb,
				audit_checksum = $3,
				version = version + 1,
				updated_at = $4
			WHERE tenant_id = $5 AND id = $6 AND version = $7
			RETURNING id, tenant_id, idempotency_key, status, payload_json, audit_checksum, version, created_at, updated_at
		`;
		const result = await this.db.query<RawFeatureStateDbRow>(sql, [
			params.status,
			JSON.stringify(params.payload),
			params.auditChecksum,
			nowIso,
			params.tenantId,
			params.id,
			params.expectedVersion,
		]);

		if (result.rows.length === 0) {
			throw new OptimisticLockError(params.id, params.expectedVersion);
		}
		return mapFeatureRow<TPayload>(result.rows[0]);
	}

	public async deleteById(tenantId: string, id: string): Promise<boolean> {
		const sql = `
			DELETE FROM ${this.tableName}
			WHERE tenant_id = $1 AND id = $2
		`;
		const result = await this.db.query(sql, [tenantId, id]);
		return result.rowCount > 0;
	}
}

interface RawLedgerDbRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	actor_id: string;
	feature_id: string;
	entity_id: string;
	action: string;
	latency_ms: number;
	prev_checksum: string;
	entry_checksum: string;
	created_at: string | Date;
}

export interface UsageAuditLedgerEntry {
	readonly id: string;
	readonly tenantId: string;
	readonly actorId: string;
	readonly featureId: string;
	readonly entityId: string;
	readonly action: string;
	readonly latencyMs: number;
	readonly prevChecksum: string;
	readonly entryChecksum: string;
	readonly createdAt: string;
}

const GENESIS_CHECKSUM = '0'.repeat(64);

export class PostgresUsageLedgerRepository {
	constructor(private readonly db: SqlQueryExecutor) {}

	public async append(params: {
		tenantId: string;
		actorId: string;
		featureId: string;
		entityId: string;
		action: string;
		latencyMs: number;
	}): Promise<UsageAuditLedgerEntry> {
		const latest = await this.db.query<{ entry_checksum: string }>(
			'SELECT entry_checksum FROM nrj8n_usage_audit_ledger WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 1',
			[params.tenantId],
		);
		const prevChecksum = latest.rows[0]?.entry_checksum ?? GENESIS_CHECKSUM;
		const id = randomUUID();
		const createdAt = new Date().toISOString();
		const entryChecksum = sha256Canonical({
			id,
			tenantId: params.tenantId,
			actorId: params.actorId,
			featureId: params.featureId,
			entityId: params.entityId,
			action: params.action,
			latencyMs: params.latencyMs,
			prevChecksum,
			createdAt,
		});

		await this.db.query(
			`INSERT INTO nrj8n_usage_audit_ledger
				(id, tenant_id, actor_id, feature_id, entity_id, action, latency_ms, prev_checksum, entry_checksum, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			[
				id,
				params.tenantId,
				params.actorId,
				params.featureId,
				params.entityId,
				params.action,
				Math.max(0, Math.round(params.latencyMs)),
				prevChecksum,
				entryChecksum,
				createdAt,
			],
		);

		return {
			id,
			tenantId: params.tenantId,
			actorId: params.actorId,
			featureId: params.featureId,
			entityId: params.entityId,
			action: params.action,
			latencyMs: Math.max(0, Math.round(params.latencyMs)),
			prevChecksum,
			entryChecksum,
			createdAt,
		};
	}

	public async listByTenant(
		tenantId: string,
		limit = 50,
	): Promise<readonly UsageAuditLedgerEntry[]> {
		const res = await this.db.query<RawLedgerDbRow>(
			`SELECT id, tenant_id, actor_id, feature_id, entity_id, action, latency_ms, prev_checksum, entry_checksum, created_at
			 FROM nrj8n_usage_audit_ledger WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2`,
			[tenantId, Math.min(Math.max(1, limit), 200)],
		);
		return res.rows.map((r) => ({
			id: r.id,
			tenantId: r.tenant_id,
			actorId: r.actor_id,
			featureId: r.feature_id,
			entityId: r.entity_id,
			action: r.action,
			latencyMs: Number(r.latency_ms),
			prevChecksum: r.prev_checksum,
			entryChecksum: r.entry_checksum,
			createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
		}));
	}
}

export class PostgresApiKeyRepository implements ApiKeyLookupRepository {
	constructor(private readonly db: SqlQueryExecutor) {}

	public async findActiveByLookupHash(lookupHash: string): Promise<ApiKeyRecord | null> {
		const res = await this.db.query<{
			id: string;
			lookup_hash: string;
			actor_id: string;
			tenant_id: string;
			scopes: string[] | string;
			revoked_at: string | Date | null;
			expires_at: string | Date | null;
		}>(
			`SELECT id, lookup_hash, actor_id, tenant_id, scopes, revoked_at, expires_at
			 FROM nrj8n_api_key_hashes
			 WHERE lookup_hash = $1
			 LIMIT 1`,
			[lookupHash],
		);
		const row = res.rows[0];
		if (!row) return null;
		const scopes =
			typeof row.scopes === 'string' ? (JSON.parse(row.scopes) as string[]) : row.scopes;
		return {
			id: row.id,
			lookupHash: row.lookup_hash,
			actorId: row.actor_id,
			tenantId: row.tenant_id,
			scopes,
			revokedAt: row.revoked_at ? new Date(row.revoked_at) : null,
			expiresAt: row.expires_at ? new Date(row.expires_at) : null,
		};
	}
}

export class PostgresTenantMembershipRepository implements TenantMembershipRepository {
	constructor(private readonly db: SqlQueryExecutor) {}

	public async findMembership(
		actorId: string,
		tenantId: string,
	): Promise<TenantMembershipRecord | null> {
		const res = await this.db.query<{
			actor_id: string;
			tenant_id: string;
			roles: string[] | string;
			permissions: string[] | string;
			active: boolean;
		}>(
			`SELECT actor_id, tenant_id, roles, permissions, active
			 FROM nrj8n_tenant_memberships
			 WHERE actor_id = $1 AND tenant_id = $2
			 LIMIT 1`,
			[actorId, tenantId],
		);
		const row = res.rows[0];
		if (!row) return null;
		return {
			actorId: row.actor_id,
			tenantId: row.tenant_id,
			roles: typeof row.roles === 'string' ? (JSON.parse(row.roles) as string[]) : row.roles,
			permissions:
				typeof row.permissions === 'string'
					? (JSON.parse(row.permissions) as string[])
					: row.permissions,
			active: Boolean(row.active),
		};
	}
}
