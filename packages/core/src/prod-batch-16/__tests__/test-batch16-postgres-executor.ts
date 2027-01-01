import { TestPostgresSqlExecutor } from '../../prod-batch-1/__tests__/test-postgres-executor';
import type { SqlQueryResult } from '../../prod-batch-1/db/postgres-repository';
import type { Batch16TableName } from '../db/batch16-postgres-repository';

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

const BATCH16_TABLES: readonly Batch16TableName[] = [
	'nrj8n_federated_mesh_f76',
	'nrj8n_live_canvas_crdt_f77',
	'nrj8n_topology_advisor_f78',
	'nrj8n_open_weight_ai_f79',
	'nrj8n_autonomous_nl_exec_f80',
];

function detectBatch16Table(sql: string): Batch16TableName | null {
	for (const table of BATCH16_TABLES) {
		if (sql.includes(table)) {
			return table;
		}
	}
	return null;
}

export class TestBatch16PostgresExecutor extends TestPostgresSqlExecutor {
	private readonly batch16Tables = new Map<Batch16TableName, StoredFeatureRow[]>();

	constructor() {
		super();
		for (const table of BATCH16_TABLES) {
			this.batch16Tables.set(table, []);
		}
	}

	override async query<TRow extends Record<string, unknown> = Record<string, unknown>>(
		sql: string,
		params: readonly unknown[] = [],
	): Promise<SqlQueryResult<TRow>> {
		const table = detectBatch16Table(sql);
		if (!table) {
			return await super.query<TRow>(sql, params);
		}

		const rows = this.batch16Tables.get(table) ?? [];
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
			const [tenantId, limit] = params as [string, number];
			const filtered = rows
				.filter((r) => r.tenant_id === tenantId)
				.sort((a, b) => b.updated_at.localeCompare(a.updated_at))
				.slice(0, Number(limit));
			return { rows: filtered as unknown as TRow[], rowCount: filtered.length };
		}

		if (normalized.startsWith('UPDATE')) {
			const [tenantId, id, expectedVersion, payloadJson, now] = params as [
				string,
				string,
				number,
				string,
				string,
			];
			const found = rows.find(
				(r) => r.tenant_id === tenantId && r.id === id && r.version === Number(expectedVersion),
			);
			if (!found) {
				return { rows: [], rowCount: 0 };
			}
			found.version += 1;
			found.payload = JSON.parse(payloadJson);
			found.updated_at = now;
			return { rows: [found as unknown as TRow], rowCount: 1 };
		}

		if (normalized.startsWith('DELETE')) {
			const [tenantId, id] = params as [string, string];
			const idx = rows.findIndex((r) => r.tenant_id === tenantId && r.id === id);
			if (idx < 0) {
				return { rows: [], rowCount: 0 };
			}
			rows.splice(idx, 1);
			return { rows: [{ id } as unknown as TRow], rowCount: 1 };
		}

		return { rows: [], rowCount: 0 };
	}
}
