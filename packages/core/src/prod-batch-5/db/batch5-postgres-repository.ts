import { randomUUID } from 'node:crypto';
import {
	type FeatureStateRow,
	OptimisticLockError,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';

/**
 * Parameterized PostgreSQL repository for Batch 5 feature state tables (R03-F21..R03-F25).
 * Zero volatile in-memory Map adapters in production code.
 */

export type Batch5TableName =
	| 'nrj8n_perf_benchmark_runs_f21'
	| 'nrj8n_collab_crdt_snapshots_f22'
	| 'nrj8n_report_schedules_f23'
	| 'nrj8n_document_export_jobs_f24'
	| 'nrj8n_experiment_assignments_f25';

const ALLOWED_BATCH5_TABLES: ReadonlySet<Batch5TableName> = new Set([
	'nrj8n_perf_benchmark_runs_f21',
	'nrj8n_collab_crdt_snapshots_f22',
	'nrj8n_report_schedules_f23',
	'nrj8n_document_export_jobs_f24',
	'nrj8n_experiment_assignments_f25',
]);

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

function mapRow<TPayload>(row: RawFeatureStateDbRow): FeatureStateRow<TPayload> {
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

export class PostgresBatch5FeatureRepository<TPayload = Record<string, unknown>> {
	private readonly tableName: string;
	private readonly db: SqlQueryExecutor;

	constructor(db: SqlQueryExecutor, tableName: Batch5TableName) {
		if (!ALLOWED_BATCH5_TABLES.has(tableName)) {
			throw new Error(`Disallowed Batch 5 table name: ${String(tableName)}`);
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
				throw new Error('Failed to insert or retrieve idempotent Batch 5 feature state row.');
			}
			return { record: raced, deduplicated: true };
		}

		return { record: mapRow<TPayload>(result.rows[0]), deduplicated: false };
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
		return result.rows[0] ? mapRow<TPayload>(result.rows[0]) : null;
	}

	async findById(tenantId: string, id: string): Promise<FeatureStateRow<TPayload> | null> {
		const sql = `
			SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, version, created_at, updated_at
			FROM ${this.tableName}
			WHERE tenant_id = $1 AND id = $2
			LIMIT 1
		`;
		const result = await this.db.query<RawFeatureStateDbRow>(sql, [tenantId, id]);
		return result.rows[0] ? mapRow<TPayload>(result.rows[0]) : null;
	}

	async listByTenant(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<TPayload>>> {
		const safeLimit = Math.min(Math.max(1, Math.trunc(limit)), 200);
		const safeOffset = Math.max(0, Math.trunc(offset));
		const sql = `
			SELECT id, tenant_id, idempotency_key, status, payload_json, audit_checksum, version, created_at, updated_at
			FROM ${this.tableName}
			WHERE tenant_id = $1
			ORDER BY created_at DESC
			LIMIT $2 OFFSET $3
		`;
		const result = await this.db.query<RawFeatureStateDbRow>(sql, [
			tenantId,
			safeLimit,
			safeOffset,
		]);
		return result.rows.map((row) => mapRow<TPayload>(row));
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
		return mapRow<TPayload>(result.rows[0]);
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
			RETURNING id
		`;
		const result = await this.db.query<{ id: string }>(sql, [tenantId, id]);
		return result.rows.length > 0;
	}
}
