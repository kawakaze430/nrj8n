import { TestPostgresSqlExecutor } from '../../prod-batch-1/__tests__/test-postgres-executor';
import type { SqlQueryResult } from '../../prod-batch-1/db/postgres-repository';
import type { Batch11TableName } from '../db/batch11-postgres-repository';

interface StoredFeatureRow {
	id: string;
	tenant_id: string;
	idempotency_key: string;
	version: number;
	payload: unknown;
	created_by: string;
	created_at: string;
	updated_at: string;
}

const BATCH11_TABLES: readonly Batch11TableName[] = [
	'nrj8n_agent_checkpoint_handoffs_f51',
	'nrj8n_cdc_stream_batches_f52',
	'nrj8n_gitops_workflow_branches_f53',
	'nrj8n_hitl_approval_cards_f54',
	'nrj8n_embedded_ipaas_sdks_f55',
];

function detectBatch11Table(sql: string): Batch11TableName | null {
	for (const table of BATCH11_TABLES) {
		if (sql.includes(table)) {
			return table;
		}
	}
	return null;
}

export class TestBatch11PostgresExecutor extends TestPostgresSqlExecutor {
	private readonly batch11Tables = new Map<Batch11TableName, StoredFeatureRow[]>();

	constructor() {
		super();
		for (const table of BATCH11_TABLES) {
			this.batch11Tables.set(table, []);
		}
	}

	override async query<TRow extends Record<string, unknown> = Record<string, unknown>>(
		sql: string,
		params: readonly unknown[] = [],
	): Promise<SqlQueryResult<TRow>> {
		const table = detectBatch11Table(sql);
		if (!table) {
			return await super.query<TRow>(sql, params);
		}

		const rows = this.batch11Tables.get(table) ?? [];
		const normalized = sql.replace(/\s+/g, ' ').trim();

		if (normalized.startsWith('INSERT INTO')) {
			const [id, tenantId, idempotencyKey, payloadJson, createdBy, now] = params as [
				string,
				string,
				string,
				string,
				string,
				string,
			];
			const duplicate = rows.find(
				(r) => r.tenant_id === tenantId && r.idempotency_key === idempotencyKey,
			);
			if (duplicate) {
				return { rows: [], rowCount: 0 };
			}
			const record: StoredFeatureRow = {
				id,
				tenant_id: tenantId,
				idempotency_key: idempotencyKey,
				version: 1,
				payload: JSON.parse(payloadJson),
				created_by: createdBy,
				created_at: now,
				updated_at: now,
			};
			rows.push(record);
			return { rows: [record as unknown as TRow], rowCount: 1 };
		}

		if (normalized.startsWith('SELECT') && normalized.includes('AND idempotency_key = $2')) {
			const [tenantId, idempotencyKey] = params as [string, string];
			const found = rows.find(
				(r) => r.tenant_id === tenantId && r.idempotency_key === idempotencyKey,
			);
			return { rows: found ? [found as unknown as TRow] : [], rowCount: found ? 1 : 0 };
		}

		if (normalized.startsWith('SELECT') && normalized.includes('AND id = $2')) {
			const [tenantId, id] = params as [string, string];
			const found = rows.find((r) => r.tenant_id === tenantId && r.id === id);
			return { rows: found ? [found as unknown as TRow] : [], rowCount: found ? 1 : 0 };
		}

		if (normalized.startsWith('SELECT') && normalized.includes('ORDER BY updated_at DESC')) {
			const [tenantId, limit, offset] = params as [string, number, number];
			const matched = rows
				.filter((r) => r.tenant_id === tenantId)
				.sort((a, b) => b.updated_at.localeCompare(a.updated_at))
				.slice(offset, offset + limit);
			return { rows: matched as unknown as TRow[], rowCount: matched.length };
		}

		if (normalized.startsWith('UPDATE')) {
			const [payloadJson, now, tenantId, id, expectedVersion] = params as [
				string,
				string,
				string,
				string,
				number,
			];
			const target = rows.find(
				(r) => r.tenant_id === tenantId && r.id === id && r.version === expectedVersion,
			);
			if (!target) {
				return { rows: [], rowCount: 0 };
			}
			target.payload = JSON.parse(payloadJson);
			target.version += 1;
			target.updated_at = now;
			return { rows: [target as unknown as TRow], rowCount: 1 };
		}

		if (normalized.startsWith('DELETE')) {
			const [tenantId, id] = params as [string, string];
			const idx = rows.findIndex((r) => r.tenant_id === tenantId && r.id === id);
			if (idx === -1) {
				return { rows: [], rowCount: 0 };
			}
			const [removed] = rows.splice(idx, 1);
			return { rows: [{ id: removed.id } as unknown as TRow], rowCount: 1 };
		}

		throw new Error(`Unsupported Batch 11 SQL query in TestBatch11PostgresExecutor: ${normalized}`);
	}
}
