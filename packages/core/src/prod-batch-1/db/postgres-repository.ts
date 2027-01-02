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
	/** The n8n database table prefix, when configured. */
	readonly tablePrefix?: string;
	query<TRow extends Record<string, unknown> = Record<string, unknown>>(
		sql: string,
		params?: readonly unknown[],
	): Promise<SqlQueryResult<TRow>>;
}

/** Accept only repository-owned table identifiers, with the host migration prefix. */
export function qualifyNrj8nTable(db: SqlQueryExecutor, name: string): string {
	if (!/^nrj8n_[a-z0-9_]+$/.test(name)) {
		throw new Error('Disallowed NRJ8N table identifier.');
	}
	const prefix = db.tablePrefix ?? '';
	if (prefix.includes('\0') || Buffer.byteLength(prefix + name, 'utf8') > 63) {
		throw new Error('Invalid PostgreSQL table prefix.');
	}
	return prefix ? '"' + (prefix + name).replace(/"/g, '""') + '"' : name;
}

export interface StructuredTypeOrmQueryRunner {
	query(sql: string, parameters?: unknown[], useStructuredResult?: boolean): Promise<unknown>;
}

/** Use a TypeORM QueryRunner so all queries stay on its active connection/transaction. */
export function createNrj8nQueryExecutor(
	runner: StructuredTypeOrmQueryRunner,
	tablePrefix = '',
): SqlQueryExecutor {
	return {
		tablePrefix,
		async query<TRow extends Record<string, unknown>>(
			sql: string,
			params: readonly unknown[] = [],
		): Promise<SqlQueryResult<TRow>> {
			const result = await runner.query(sql, [...params], true);
			if (
				!result ||
				typeof result !== 'object' ||
				!('records' in result) ||
				!Array.isArray(result.records)
			) {
				throw new Error('TypeORM structured SQL result is required.');
			}
			const affected = 'affected' in result ? result.affected : undefined;
			const rowCount = typeof affected === 'number' ? affected : result.records.length;
			if (!Number.isSafeInteger(rowCount) || rowCount < 0) {
				throw new Error('Invalid TypeORM affected row count.');
			}
			return { rows: result.records as TRow[], rowCount };
		},
	};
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
	readonly statusCode = 409 as const;
	readonly code = 'VERSION_CONFLICT' as const;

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
	private readonly tableName: string;
	private readonly db: SqlQueryExecutor;

	constructor(db: SqlQueryExecutor, tableName: Batch1TableName) {
		if (!ALLOWED_TABLES.has(tableName)) {
			throw new Error(`Disallowed table name: ${String(tableName)}`);
		}
		this.db = db;
		this.tableName = qualifyNrj8nTable(db, tableName);
	}

	async createIdempotent(params: {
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

	async findByIdempotencyKey(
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

	async findById(tenantId: string, id: string): Promise<FeatureStateRow<TPayload> | null> {
		const sql = `
			SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, version, created_at, updated_at
			FROM ${this.tableName}
			WHERE tenant_id = $1 AND id = $2
			LIMIT 1
		`;
		const result = await this.db.query<RawFeatureStateDbRow>(sql, [tenantId, id]);
		return result.rows[0] ? mapFeatureRow<TPayload>(result.rows[0]) : null;
	}

	async listByTenant(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<TPayload>>> {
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

	async updateWithOptimisticLock(params: {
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

	async deleteVersioned(tenantId: string, id: string, expectedVersion: number): Promise<boolean> {
		const result = await this.db.query<{ id: string }>(
			`DELETE FROM ${this.tableName}
			 WHERE tenant_id = $1 AND id = $2 AND version = $3 RETURNING id`,
			[tenantId, id, expectedVersion],
		);
		return result.rows.length === 1;
	}

	async deleteById(tenantId: string, id: string): Promise<boolean> {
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
	private readonly db: SqlQueryExecutor;

	constructor(db: SqlQueryExecutor) {
		this.db = db;
	}

	async append(params: {
		tenantId: string;
		actorId: string;
		featureId: string;
		entityId: string;
		action: string;
		latencyMs: number;
	}): Promise<UsageAuditLedgerEntry> {
		const ledger = qualifyNrj8nTable(this.db, 'nrj8n_usage_audit_ledger');
		const heads = qualifyNrj8nTable(this.db, 'nrj8n_usage_audit_heads');
		if (
			!Number.isFinite(params.latencyMs) ||
			params.latencyMs < 0 ||
			Math.round(params.latencyMs) > 2_147_483_647
		) {
			throw new RangeError('Invalid usage latency.');
		}
		// Hash and store the exact same integer value.
		const latencyMs = Math.round(params.latencyMs);

		// Compare-and-swap the per-tenant head and insert the corresponding
		// immutable event in one SQL statement. If another writer advances the
		// head, no ledger row is inserted; retry with the now-current head.
		for (let attempt = 0; attempt < 64; attempt += 1) {
			const latest = await this.db.query<{ entry_checksum: string }>(
				`SELECT entry_checksum FROM ${heads} WHERE tenant_id = $1`,
				[params.tenantId],
			);
			const prevChecksum = latest.rows[0]?.entry_checksum ?? GENESIS_CHECKSUM;
			const id = randomUUID();
			const createdAt = new Date().toISOString();
			const fields = {
				id,
				tenantId: params.tenantId,
				actorId: params.actorId,
				featureId: params.featureId,
				entityId: params.entityId,
				action: params.action,
				latencyMs,
				prevChecksum,
				createdAt,
			};
			const entryChecksum = sha256Canonical(fields);
			const inserted = await this.db.query<{ id: string }>(
				`WITH advanced AS (
					INSERT INTO ${heads} AS head (tenant_id, entry_checksum, updated_at)
					VALUES ($2, $9, $10)
					ON CONFLICT (tenant_id) DO UPDATE
					SET entry_checksum = EXCLUDED.entry_checksum, updated_at = EXCLUDED.updated_at
					WHERE head.entry_checksum = $8
					RETURNING tenant_id
				 )
				 INSERT INTO ${ledger}
					(id, tenant_id, actor_id, feature_id, entity_id, action, latency_ms, prev_checksum, entry_checksum, created_at)
				 SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10 FROM advanced
				 RETURNING id`,
				[
					id,
					params.tenantId,
					params.actorId,
					params.featureId,
					params.entityId,
					params.action,
					latencyMs,
					prevChecksum,
					entryChecksum,
					createdAt,
				],
			);
			if (inserted.rowCount === 1) return { ...fields, entryChecksum };
			if (inserted.rowCount !== 0) {
				throw new Error('Unexpected usage ledger insert result.');
			}
		}
		throw new Error('Usage ledger contention exceeded bounded retries.');
	}

	async listByTenant(tenantId: string, limit = 50): Promise<readonly UsageAuditLedgerEntry[]> {
		const ledger = qualifyNrj8nTable(this.db, 'nrj8n_usage_audit_ledger');
		const res = await this.db.query<RawLedgerDbRow>(
			`SELECT id, tenant_id, actor_id, feature_id, entity_id, action, latency_ms, prev_checksum, entry_checksum, created_at
			 FROM ${ledger} WHERE tenant_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2`,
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
			createdAt:
				r.created_at instanceof Date
					? r.created_at.toISOString()
					: new Date(r.created_at).toISOString(),
		}));
	}
}

/** PostgreSQL-backed token bucket. One conflict-upsert locks the tenant/bucket row
 * and persists the decision and balance atomically across replicas. */
export class PostgresTenantRateLimiter {
	private readonly capacity: number;
	private readonly refillPerSecond: number;
	private readonly db: SqlQueryExecutor;

	constructor(db: SqlQueryExecutor, options?: { capacity?: number; refillPerSecond?: number }) {
		this.db = db;
		this.capacity = options?.capacity ?? 60;
		this.refillPerSecond = options?.refillPerSecond ?? 10;
		if (
			!Number.isFinite(this.capacity) ||
			this.capacity <= 0 ||
			!Number.isFinite(this.refillPerSecond) ||
			this.refillPerSecond <= 0 ||
			Math.ceil(this.capacity / this.refillPerSecond) > 2_147_483_647
		) {
			throw new RangeError('Invalid distributed rate-limit policy.');
		}
	}

	async consume(
		tenantId: string,
		bucket: string,
		cost = 1,
	): Promise<{ allowed: boolean; retryAfterSeconds: number }> {
		if (
			!tenantId.trim() ||
			!bucket.trim() ||
			!Number.isFinite(cost) ||
			cost <= 0 ||
			cost > this.capacity
		) {
			throw new RangeError('Invalid distributed rate-limit key or cost.');
		}
		const table = qualifyNrj8nTable(this.db, 'nrj8n_rate_limit_buckets');
		// All decisions use the database clock. EXCLUDED carries the sampled
		// time through a concurrent ON CONFLICT wait; backwards time adds zero.
		const available = `LEAST($3::double precision, bucket.tokens +
			GREATEST(0, EXCLUDED.last_refill_ms - bucket.last_refill_ms)::double precision
			/ 1000.0 * $4::double precision)`;
		const allowed = `${available} >= $5::double precision`;
		const result = await this.db.query<{ allowed: boolean; retry_after_seconds: number }>(
			`WITH instant AS (
				SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms
			 )
			 INSERT INTO ${table} AS bucket
				(tenant_id, bucket_key, tokens, last_refill_ms, allowed, retry_after_seconds)
			 SELECT $1, $2, $3::double precision - $5::double precision, now_ms, TRUE, 0 FROM instant
			 ON CONFLICT (tenant_id, bucket_key) DO UPDATE SET
				tokens = CASE WHEN ${allowed} THEN ${available} - $5::double precision
					ELSE ${available} END,
				last_refill_ms = GREATEST(bucket.last_refill_ms, EXCLUDED.last_refill_ms),
				allowed = ${allowed},
				retry_after_seconds = CASE WHEN ${allowed} THEN 0
					ELSE GREATEST(1, CEIL(($5::double precision - ${available}) / $4::double precision))::integer END
			 RETURNING allowed, retry_after_seconds`,
			[tenantId, bucket, this.capacity, this.refillPerSecond, cost],
		);
		const row = result.rows[0];
		if (
			!row ||
			typeof row.allowed !== 'boolean' ||
			!Number.isSafeInteger(row.retry_after_seconds) ||
			(row.allowed ? row.retry_after_seconds !== 0 : row.retry_after_seconds < 1)
		) {
			throw new Error('Missing or invalid distributed rate-limit decision.');
		}
		return { allowed: row.allowed, retryAfterSeconds: row.retry_after_seconds };
	}
}

export class PostgresApiKeyRepository implements ApiKeyLookupRepository {
	private readonly db: SqlQueryExecutor;

	constructor(db: SqlQueryExecutor) {
		this.db = db;
	}

	async findActiveByLookupHash(lookupHash: string): Promise<ApiKeyRecord | null> {
		const table = qualifyNrj8nTable(this.db, 'nrj8n_api_key_hashes');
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
			 FROM ${table}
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
	private readonly db: SqlQueryExecutor;

	constructor(db: SqlQueryExecutor) {
		this.db = db;
	}

	async findMembership(actorId: string, tenantId: string): Promise<TenantMembershipRecord | null> {
		const table = qualifyNrj8nTable(this.db, 'nrj8n_tenant_memberships');
		const res = await this.db.query<{
			actor_id: string;
			tenant_id: string;
			roles: string[] | string;
			permissions: string[] | string;
			active: boolean;
		}>(
			`SELECT actor_id, tenant_id, roles, permissions, active
			 FROM ${table}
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
