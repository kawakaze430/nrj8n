import { TestPostgresSqlExecutor } from '../../prod-batch-1/__tests__/test-postgres-executor';
import type { SqlQueryExecutor, SqlQueryResult } from '../../prod-batch-1/db/postgres-repository';
import type { Batch4TableName } from '../db/batch4-postgres-repository';

interface StoredFeatureRow {
	id: string;
	tenant_id: string;
	idempotency_key: string;
	status: string;
	payload_json: string;
	audit_checksum: string;
	version: number;
	created_at: string;
	updated_at: string;
}

const BATCH4_TABLES: readonly Batch4TableName[] = [
	'nrj8n_frozen_sdk_contracts_f16',
	'nrj8n_storage_partition_catalog_f17',
	'nrj8n_zk_e2ee_vault_f18',
	'nrj8n_importer_templates_f19',
	'nrj8n_stripe_billing_metering_f20',
];

function extractBatch4Table(sql: string): Batch4TableName | null {
	for (const table of BATCH4_TABLES) {
		if (sql.includes(table)) return table;
	}
	return null;
}

/**
 * Test SQL executor extending TestPostgresSqlExecutor with Batch 4 tables (R03-F16..R03-F20).
 */
export class TestBatch4PostgresSqlExecutor
	extends TestPostgresSqlExecutor
	implements SqlQueryExecutor
{
	public readonly batch4Tables: Record<Batch4TableName, StoredFeatureRow[]> = {
		nrj8n_frozen_sdk_contracts_f16: [],
		nrj8n_storage_partition_catalog_f17: [],
		nrj8n_zk_e2ee_vault_f18: [],
		nrj8n_importer_templates_f19: [],
		nrj8n_stripe_billing_metering_f20: [],
	};

	public override async query<TRow extends Record<string, unknown> = Record<string, unknown>>(
		sql: string,
		params: readonly unknown[] = [],
	): Promise<SqlQueryResult<TRow>> {
		const normalized = sql.replace(/\s+/g, ' ').trim();
		const table = extractBatch4Table(normalized);
		if (!table) {
			return super.query<TRow>(sql, params);
		}
		const rows = this.batch4Tables[table];

		if (normalized.startsWith(`INSERT INTO ${table}`)) {
			const [id, tenantId, idempotencyKey, status, payloadJson, auditChecksum, nowIso] = params as [
				string,
				string,
				string,
				string,
				string,
				string,
				string,
			];
			const dup = rows.find(
				(r) => r.tenant_id === tenantId && r.idempotency_key === idempotencyKey,
			);
			if (dup) {
				return { rows: [], rowCount: 0 };
			}
			const created: StoredFeatureRow = {
				id,
				tenant_id: tenantId,
				idempotency_key: idempotencyKey,
				status,
				payload_json: payloadJson,
				audit_checksum: auditChecksum,
				version: 1,
				created_at: nowIso,
				updated_at: nowIso,
			};
			rows.push(created);
			return { rows: [created as unknown as TRow], rowCount: 1 };
		}

		if (
			normalized.startsWith('SELECT') &&
			normalized.includes('WHERE tenant_id = $1 AND idempotency_key = $2')
		) {
			const [tenantId, idempotencyKey] = params as [string, string];
			const match = rows.find(
				(r) => r.tenant_id === tenantId && r.idempotency_key === idempotencyKey,
			);
			return { rows: match ? [match as unknown as TRow] : [], rowCount: match ? 1 : 0 };
		}

		if (
			normalized.startsWith('SELECT') &&
			normalized.includes('WHERE tenant_id = $1 AND id = $2')
		) {
			const [tenantId, id] = params as [string, string];
			const match = rows.find((r) => r.tenant_id === tenantId && r.id === id);
			return { rows: match ? [match as unknown as TRow] : [], rowCount: match ? 1 : 0 };
		}

		if (normalized.startsWith('SELECT') && normalized.includes('ORDER BY created_at DESC')) {
			const [tenantId, limit, offset] = params as [string, number, number];
			const filtered = rows
				.filter((r) => r.tenant_id === tenantId)
				.sort((a, b) => b.created_at.localeCompare(a.created_at))
				.slice(offset, offset + limit);
			return { rows: filtered as unknown as TRow[], rowCount: filtered.length };
		}

		if (normalized.startsWith(`UPDATE ${table}`)) {
			const [status, payloadJson, auditChecksum, nowIso, tenantId, id, expectedVersion] =
				params as [string, string, string, string, string, string, number];
			const idx = rows.findIndex(
				(r) => r.tenant_id === tenantId && r.id === id && r.version === expectedVersion,
			);
			if (idx < 0) {
				return { rows: [], rowCount: 0 };
			}
			const updated: StoredFeatureRow = {
				...rows[idx],
				status,
				payload_json: payloadJson,
				audit_checksum: auditChecksum,
				version: rows[idx].version + 1,
				updated_at: nowIso,
			};
			rows[idx] = updated;
			return { rows: [updated as unknown as TRow], rowCount: 1 };
		}

		if (normalized.startsWith(`DELETE FROM ${table}`)) {
			const [tenantId, id] = params as [string, string];
			const idx = rows.findIndex((r) => r.tenant_id === tenantId && r.id === id);
			if (idx < 0) {
				return { rows: [], rowCount: 0 };
			}
			rows.splice(idx, 1);
			return { rows: [{ id } as unknown as TRow], rowCount: 1 };
		}

		throw new Error(`Unsupported Batch 4 test SQL: ${normalized}`);
	}
}
