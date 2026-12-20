import { TestPostgresSqlExecutor } from '../../prod-batch-1/__tests__/test-postgres-executor';
import type { SqlQueryResult } from '../../prod-batch-1/db/postgres-repository';
import type { Batch5TableName } from '../db/batch5-postgres-repository';

interface Batch5Row {
	id: string;
	tenant_id: string;
	idempotency_key: string;
	status: string;
	payload_json: unknown;
	audit_checksum: string;
	version: number;
	created_at: string;
	updated_at: string;
}

const BATCH5_TABLES: readonly Batch5TableName[] = [
	'nrj8n_perf_benchmark_runs_f21',
	'nrj8n_collab_crdt_snapshots_f22',
	'nrj8n_report_schedules_f23',
	'nrj8n_document_export_jobs_f24',
	'nrj8n_experiment_assignments_f25',
];

function extractBatch5Table(sql: string): Batch5TableName | null {
	for (const table of BATCH5_TABLES) {
		if (sql.includes(table)) {
			return table;
		}
	}
	return null;
}

/**
 * Parameterized SQL test harness extending TestPostgresSqlExecutor for Batch 5 tables (R03-F21..R03-F25).
 * Used strictly in Vitest integration suites when no live PostgreSQL daemon is running.
 */
export class TestBatch5PostgresExecutor extends TestPostgresSqlExecutor {
	private readonly batch5Tables: Map<Batch5TableName, Batch5Row[]> = new Map();

	constructor() {
		super();
		for (const table of BATCH5_TABLES) {
			this.batch5Tables.set(table, []);
		}
	}

	public override async query<T extends Record<string, unknown> = Record<string, unknown>>(
		sql: string,
		params: readonly unknown[] = [],
	): Promise<SqlQueryResult<T>> {
		const table = extractBatch5Table(sql);
		if (!table) {
			return await super.query<T>(sql, params);
		}

		const rows = this.batch5Tables.get(table) ?? [];
		const normalized = sql.replace(/\s+/g, ' ').trim();

		if (normalized.startsWith('INSERT INTO')) {
			const [id, tenantId, idempotencyKey, status, payloadJson, auditChecksum, nowIso] = params;
			const duplicate = rows.find(
				(r) => r.tenant_id === tenantId && r.idempotency_key === idempotencyKey,
			);
			if (duplicate) {
				return { rows: [], rowCount: 0 };
			}
			const created: Batch5Row = {
				id: String(id),
				tenant_id: String(tenantId),
				idempotency_key: String(idempotencyKey),
				status: String(status),
				payload_json: typeof payloadJson === 'string' ? JSON.parse(payloadJson) : payloadJson,
				audit_checksum: String(auditChecksum),
				version: 1,
				created_at: String(nowIso),
				updated_at: String(nowIso),
			};
			rows.push(created);
			return { rows: [created as unknown as T], rowCount: 1 };
		}

		if (normalized.startsWith('SELECT') && normalized.includes('idempotency_key = $2')) {
			const [tenantId, idempotencyKey] = params;
			const found = rows.find(
				(r) => r.tenant_id === tenantId && r.idempotency_key === idempotencyKey,
			);
			return { rows: found ? [found as unknown as T] : [], rowCount: found ? 1 : 0 };
		}

		if (normalized.startsWith('SELECT') && normalized.includes('id = $2')) {
			const [tenantId, id] = params;
			const found = rows.find((r) => r.tenant_id === tenantId && r.id === id);
			return { rows: found ? [found as unknown as T] : [], rowCount: found ? 1 : 0 };
		}

		if (normalized.startsWith('SELECT') && normalized.includes('ORDER BY created_at DESC')) {
			const [tenantId, limit, offset] = params;
			const filtered = rows
				.filter((r) => r.tenant_id === tenantId)
				.sort((a, b) => b.created_at.localeCompare(a.created_at))
				.slice(Number(offset), Number(offset) + Number(limit));
			return { rows: filtered as unknown as T[], rowCount: filtered.length };
		}

		if (normalized.startsWith('UPDATE')) {
			const [status, payloadJson, auditChecksum, nowIso, tenantId, id, expectedVersion] = params;
			const found = rows.find(
				(r) => r.tenant_id === tenantId && r.id === id && r.version === Number(expectedVersion),
			);
			if (!found) {
				return { rows: [], rowCount: 0 };
			}
			found.status = String(status);
			found.payload_json = typeof payloadJson === 'string' ? JSON.parse(payloadJson) : payloadJson;
			found.audit_checksum = String(auditChecksum);
			found.version += 1;
			found.updated_at = String(nowIso);
			return { rows: [found as unknown as T], rowCount: 1 };
		}

		if (normalized.startsWith('DELETE FROM')) {
			const [tenantId, id] = params;
			const idx = rows.findIndex((r) => r.tenant_id === tenantId && r.id === id);
			if (idx === -1) {
				return { rows: [], rowCount: 0 };
			}
			const [removed] = rows.splice(idx, 1);
			return { rows: [{ id: removed.id } as unknown as T], rowCount: 1 };
		}

		return await super.query<T>(sql, params);
	}
}
