import { randomUUID } from 'node:crypto';
import {
	type FeatureStateRow,
	OptimisticLockError,
	qualifyNrj8nTable,
	type SqlQueryExecutor,
} from '../../prod-batch-1/db/postgres-repository';
import { sha256Canonical } from '../../prod-batch-1/shared/resilience-and-crypto';

export type Batch11TableName =
	| 'nrj8n_agent_checkpoint_handoffs_f51'
	| 'nrj8n_cdc_stream_batches_f52'
	| 'nrj8n_gitops_workflow_branches_f53'
	| 'nrj8n_hitl_approval_cards_f54'
	| 'nrj8n_embedded_ipaas_sdks_f55';

const ALLOWED_BATCH11_TABLES: ReadonlySet<string> = new Set<Batch11TableName>([
	'nrj8n_agent_checkpoint_handoffs_f51',
	'nrj8n_cdc_stream_batches_f52',
	'nrj8n_gitops_workflow_branches_f53',
	'nrj8n_hitl_approval_cards_f54',
	'nrj8n_embedded_ipaas_sdks_f55',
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

export class PostgresBatch11FeatureRepository<TPayload> {
	private readonly tableName: string;

	constructor(
		private readonly db: SqlQueryExecutor,
		tableName: Batch11TableName,
	) {
		if (!ALLOWED_BATCH11_TABLES.has(tableName)) {
			throw new Error(`Invalid Batch 11 table name: ${tableName}`);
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
		if (!inserted) {
			const raced = await this.findByIdempotencyKey(params.tenantId, params.idempotencyKey);
			if (raced) {
				return { row: raced, deduplicated: true };
			}
			throw new Error(`Failed to insert row into ${this.tableName}`);
		}

		return { row: mapRawRow<TPayload>(inserted), deduplicated: false };
	}

	async listByTenant(
		tenantId: string,
		limit = 50,
		offset = 0,
	): Promise<ReadonlyArray<FeatureStateRow<TPayload>>> {
		const safeLimit = Math.min(Math.max(1, Math.trunc(limit)), 200);
		const safeOffset = Math.max(0, Math.trunc(offset));
		const res = await this.db.query<RawFeatureDbRow>(
			`SELECT id, tenant_id, idempotency_key, version, payload, created_by, created_at, updated_at
			 FROM ${this.tableName}
			 WHERE tenant_id = $1
			 ORDER BY updated_at DESC
			 LIMIT $2 OFFSET $3`,
			[tenantId, safeLimit, safeOffset],
		);
		return res.rows.map((r) => mapRawRow<TPayload>(r));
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

	async updateWithOptimisticLock(params: {
		tenantId: string;
		id: string;
		expectedVersion: number;
		payload: TPayload;
	}): Promise<FeatureStateRow<TPayload> | null> {
		const now = new Date().toISOString();
		const res = await this.db.query<RawFeatureDbRow>(
			`UPDATE ${this.tableName}
			 SET payload = $1::jsonb, version = version + 1, updated_at = $2
			 WHERE tenant_id = $3 AND id = $4 AND version = $5
			 RETURNING id, tenant_id, idempotency_key, version, payload, created_by, created_at, updated_at`,
			[JSON.stringify(params.payload), now, params.tenantId, params.id, params.expectedVersion],
		);

		const updated = res.rows[0];
		if (updated) {
			return mapRawRow<TPayload>(updated);
		}

		const current = await this.findById(params.tenantId, params.id);
		if (!current) {
			return null;
		}
		throw new OptimisticLockError(params.id, params.expectedVersion);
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
		const res = await this.db.query<{ id: string }>(
			`DELETE FROM ${this.tableName}
			 WHERE tenant_id = $1 AND id = $2
			 RETURNING id`,
			[tenantId, id],
		);
		return res.rows.length > 0;
	}
}
