import { randomUUID } from 'node:crypto';
import {
	type FeatureStateRow,
	OptimisticLockError,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { sha256Canonical } from '../../prod-batch-1/shared/resilience-and-crypto';

export type Batch16TableName =
	| 'nrj8n_federated_mesh_f76'
	| 'nrj8n_live_canvas_crdt_f77'
	| 'nrj8n_topology_advisor_f78'
	| 'nrj8n_open_weight_ai_f79'
	| 'nrj8n_autonomous_nl_exec_f80';

const ALLOWED_BATCH16_TABLES: ReadonlySet<string> = new Set<Batch16TableName>([
	'nrj8n_federated_mesh_f76',
	'nrj8n_live_canvas_crdt_f77',
	'nrj8n_topology_advisor_f78',
	'nrj8n_open_weight_ai_f79',
	'nrj8n_autonomous_nl_exec_f80',
]);

interface RawFeatureDbRow extends Record<string, unknown> {
	id: string;
	tenant_id: string;
	idempotency_key: string;
	version: number;
	payload: unknown;
	created_by: string;
	created_at: string | Date;
	updated_at: string | Date;
}

function toIsoString(value: string | Date): string {
	return value instanceof Date ? value.toISOString() : String(value);
}

function mapRawRow<TPayload>(row: RawFeatureDbRow): FeatureStateRow<TPayload> {
	const parsedPayload =
		typeof row.payload === 'string'
			? (JSON.parse(row.payload) as TPayload)
			: (row.payload as TPayload);

	return {
		id: row.id,
		tenantId: row.tenant_id,
		idempotencyKey: row.idempotency_key,
		status: 'active',
		version: Number(row.version),
		payload: parsedPayload,
		auditChecksum: sha256Canonical({
			id: row.id,
			tenantId: row.tenant_id,
			version: Number(row.version),
			payload: parsedPayload,
		}),
		createdAt: toIsoString(row.created_at),
		updatedAt: toIsoString(row.updated_at),
	};
}

export class PostgresBatch16FeatureRepository<TPayload> {
	private readonly tableName: string;

	constructor(
		private readonly db: SqlQueryExecutor,
		tableName: Batch16TableName,
	) {
		if (!ALLOWED_BATCH16_TABLES.has(tableName)) {
			throw new Error(`Invalid Batch 16 table name: ${tableName}`);
		}
		this.tableName = qualifyNrj8nTable(db, tableName);
	}

	async findByIdempotencyKey(
		tenantId: string,
		idempotencyKey: string,
	): Promise<FeatureStateRow<TPayload> | null> {
		const res = await this.db.query<RawFeatureDbRow>(
			`SELECT id, tenant_id, idempotency_key, version, payload, created_by, created_at, updated_at
			 FROM ${this.tableName}
			 WHERE tenant_id = $1 AND idempotency_key = $2
			 LIMIT 1`,
			[tenantId, idempotencyKey],
		);
		const row = res.rows[0];
		return row ? mapRawRow<TPayload>(row) : null;
	}

	async createIdempotent(params: {
		tenantId: string;
		idempotencyKey: string;
		payload: TPayload;
		createdBy: string;
		id?: string;
	}): Promise<{ row: FeatureStateRow<TPayload>; deduplicated: boolean }> {
		const existing = await this.findByIdempotencyKey(params.tenantId, params.idempotencyKey);
		if (existing) {
			return { row: existing, deduplicated: true };
		}

		const id = params.id ?? randomUUID();
		const now = new Date().toISOString();
		const res = await this.db.query<RawFeatureDbRow>(
			`INSERT INTO ${this.tableName}
				(id, tenant_id, idempotency_key, version, payload, created_by, created_at, updated_at)
			 VALUES ($1, $2, $3, 1, $4::jsonb, $5, $6, $6)
			 ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
			 RETURNING id, tenant_id, idempotency_key, version, payload, created_by, created_at, updated_at`,
			[
				id,
				params.tenantId,
				params.idempotencyKey,
				JSON.stringify(params.payload),
				params.createdBy,
				now,
			],
		);

		const inserted = res.rows[0];
		if (inserted) {
			return { row: mapRawRow<TPayload>(inserted), deduplicated: false };
		}

		const conflictRow = await this.findByIdempotencyKey(params.tenantId, params.idempotencyKey);
		if (!conflictRow) {
			throw new Error(`Failed to persist row in ${this.tableName}`);
		}
		return { row: conflictRow, deduplicated: true };
	}

	async findById(tenantId: string, id: string): Promise<FeatureStateRow<TPayload> | null> {
		const res = await this.db.query<RawFeatureDbRow>(
			`SELECT id, tenant_id, idempotency_key, version, payload, created_by, created_at, updated_at
			 FROM ${this.tableName}
			 WHERE tenant_id = $1 AND id = $2
			 LIMIT 1`,
			[tenantId, id],
		);
		const row = res.rows[0];
		return row ? mapRawRow<TPayload>(row) : null;
	}

	async listByTenant(tenantId: string, limit = 50): Promise<Array<FeatureStateRow<TPayload>>> {
		const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
		const res = await this.db.query<RawFeatureDbRow>(
			`SELECT id, tenant_id, idempotency_key, version, payload, created_by, created_at, updated_at
			 FROM ${this.tableName}
			 WHERE tenant_id = $1
			 ORDER BY updated_at DESC
			 LIMIT $2`,
			[tenantId, safeLimit],
		);
		return res.rows.map((r) => mapRawRow<TPayload>(r));
	}

	async updateWithOptimisticLock(params: {
		tenantId: string;
		id: string;
		expectedVersion: number;
		payload: TPayload;
	}): Promise<FeatureStateRow<TPayload>> {
		const now = new Date().toISOString();
		const res = await this.db.query<RawFeatureDbRow>(
			`UPDATE ${this.tableName}
			 SET version = version + 1,
			     payload = $4::jsonb,
			     updated_at = $5
			 WHERE tenant_id = $1 AND id = $2 AND version = $3
			 RETURNING id, tenant_id, idempotency_key, version, payload, created_by, created_at, updated_at`,
			[params.tenantId, params.id, params.expectedVersion, JSON.stringify(params.payload), now],
		);
		const updated = res.rows[0];
		if (!updated) {
			throw new OptimisticLockError(params.id, params.expectedVersion);
		}
		return mapRawRow<TPayload>(updated);
	}

	async deleteById(tenantId: string, id: string): Promise<boolean> {
		const res = await this.db.query<{ id: string }>(
			`DELETE FROM ${this.tableName}
			 WHERE tenant_id = $1 AND id = $2
			 RETURNING id`,
			[tenantId, id],
		);
		return res.rows.length > 0;
	}
}
