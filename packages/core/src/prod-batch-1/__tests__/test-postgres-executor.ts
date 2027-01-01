import type { SqlQueryExecutor, SqlQueryResult } from '../db/postgres-repository';

/**
 * Test-only PostgreSQL SQL executor harness (strictly under __tests__/).
 * Executes the parameterized SQL queries issued by PostgresFeatureStateRepository,
 * PostgresUsageLedgerRepository, PostgresApiKeyRepository, and PostgresTenantMembershipRepository
 * so integration tests exercise real repository SQL paths without needing a live pg daemon.
 */

/** Test-double behavior only; live PostgreSQL tests verify the actual CAS statement. */
export function queryTestUsageLedger<TRow extends Record<string, unknown>>(
	ledger: Record<string, unknown>[],
	compact: string,
	params: readonly unknown[],
): SqlQueryResult<TRow> | undefined {
	if (compact.includes('FROM nrj8n_usage_audit_heads')) {
		const latest = ledger.findLast((row) => row.tenant_id === params[0]);
		const rows = latest ? [{ entry_checksum: latest.entry_checksum } as unknown as TRow] : [];
		return { rows, rowCount: rows.length };
	}
	if (compact.includes('INSERT INTO nrj8n_usage_audit_ledger')) {
		const latest = ledger.findLast((row) => row.tenant_id === params[1]);
		if ((latest?.entry_checksum ?? '0'.repeat(64)) !== params[7]) {
			return { rows: [], rowCount: 0 };
		}
		const row = {
			id: params[0],
			tenant_id: params[1],
			actor_id: params[2],
			feature_id: params[3],
			entity_id: params[4],
			action: params[5],
			latency_ms: params[6],
			prev_checksum: params[7],
			entry_checksum: params[8],
			created_at: params[9],
		};
		ledger.push(row);
		return { rows: [row as unknown as TRow], rowCount: 1 };
	}
	if (compact.includes('FROM nrj8n_usage_audit_ledger')) {
		const tenantId = String(params[0]);
		const matching = ledger
			.filter((row) => row.tenant_id === tenantId)
			.sort((a, b) =>
				String(b.created_at).localeCompare(String(a.created_at)) ||
				String(b.id).localeCompare(String(a.id)),
			);
		const rows = matching.slice(0, Number(params[1] ?? 1));
		return { rows: rows as TRow[], rowCount: rows.length };
	}
	return undefined;
}

interface TableRow extends Record<string, unknown> {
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

export class TestPostgresSqlExecutor implements SqlQueryExecutor {
	public readonly tables: Record<string, TableRow[]> = {
		nrj8n_core_f01_state_f01: [],
		nrj8n_core_f02_state_f02: [],
		nrj8n_core_f03_state_f03: [],
		nrj8n_core_f04_state_f04: [],
		nrj8n_core_f05_state_f05: [],
	};
	public readonly ledger: Record<string, unknown>[] = [];
	public readonly apiKeys: Record<string, unknown>[] = [];
	public readonly memberships: Record<string, unknown>[] = [];

	public async query<TRow extends Record<string, unknown> = Record<string, unknown>>(
		sql: string,
		params: readonly unknown[] = [],
	): Promise<SqlQueryResult<TRow>> {
		const compact = sql.replace(/\s+/g, ' ').trim();

		// API key lookup
		if (compact.includes('FROM nrj8n_api_key_hashes')) {
			const hash = String(params[0]);
			const found = this.apiKeys.filter((k) => k.lookup_hash === hash);
			return { rows: found as TRow[], rowCount: found.length };
		}

		// Tenant membership lookup
		if (compact.includes('FROM nrj8n_tenant_memberships')) {
			const actorId = String(params[0]);
			const tenantId = String(params[1]);
			const found = this.memberships.filter(
				(m) => m.actor_id === actorId && m.tenant_id === tenantId,
			);
			return { rows: found as TRow[], rowCount: found.length };
		}

		// Usage audit ledger
		const ledgerResult = queryTestUsageLedger<TRow>(this.ledger, compact, params);
		if (ledgerResult) return ledgerResult;

		// Feature state tables
		const tableMatch = compact.match(/nrj8n_core_f0[1-5]_state_f0[1-5]/);
		if (!tableMatch) {
			throw new Error(`TestPostgresSqlExecutor: unsupported SQL: ${compact}`);
		}
		const tableName = tableMatch[0];
		const rows = this.tables[tableName];

		if (compact.startsWith('INSERT INTO')) {
			const [id, tenantId, idempotencyKey, status, payloadJson, auditChecksum, nowIso] = params;
			const dup = rows.find(
				(r) => r.tenant_id === String(tenantId) && r.idempotency_key === String(idempotencyKey),
			);
			if (dup) {
				return { rows: [], rowCount: 0 };
			}
			const created: TableRow = {
				id: String(id),
				tenant_id: String(tenantId),
				idempotency_key: String(idempotencyKey),
				status: String(status),
				payload_json: String(payloadJson),
				audit_checksum: String(auditChecksum),
				version: 1,
				created_at: String(nowIso),
				updated_at: String(nowIso),
			};
			rows.push(created);
			return { rows: [created as unknown as TRow], rowCount: 1 };
		}

		if (compact.startsWith('SELECT') && compact.includes('idempotency_key = $2')) {
			const found = rows.filter(
				(r) => r.tenant_id === String(params[0]) && r.idempotency_key === String(params[1]),
			);
			return { rows: found.slice(0, 1) as unknown as TRow[], rowCount: Math.min(1, found.length) };
		}

		if (compact.startsWith('SELECT') && compact.includes('AND id = $2')) {
			const found = rows.filter(
				(r) => r.tenant_id === String(params[0]) && r.id === String(params[1]),
			);
			return { rows: found.slice(0, 1) as unknown as TRow[], rowCount: Math.min(1, found.length) };
		}

		if (compact.startsWith('SELECT') && compact.includes('ORDER BY updated_at DESC')) {
			const tenantId = String(params[0]);
			const limit = Number(params[1] ?? 50);
			const offset = Number(params[2] ?? 0);
			const found = rows
				.filter((r) => r.tenant_id === tenantId)
				.sort((a, b) => b.updated_at.localeCompare(a.updated_at))
				.slice(offset, offset + limit);
			return { rows: found as unknown as TRow[], rowCount: found.length };
		}

		if (compact.startsWith('UPDATE')) {
			const [status, payloadJson, auditChecksum, nowIso, tenantId, id, expectedVersion] = params;
			const target = rows.find(
				(r) =>
					r.tenant_id === String(tenantId) &&
					r.id === String(id) &&
					r.version === Number(expectedVersion),
			);
			if (!target) {
				return { rows: [], rowCount: 0 };
			}
			target.status = String(status);
			target.payload_json = String(payloadJson);
			target.audit_checksum = String(auditChecksum);
			target.version += 1;
			target.updated_at = String(nowIso);
			return { rows: [target as unknown as TRow], rowCount: 1 };
		}

		if (compact.startsWith('DELETE FROM')) {
			const tenantId = String(params[0]);
			const id = String(params[1]);
			const idx = rows.findIndex((r) => r.tenant_id === tenantId && r.id === id);
			if (idx === -1) {
				return { rows: [], rowCount: 0 };
			}
			rows.splice(idx, 1);
			return { rows: [], rowCount: 1 };
		}

		throw new Error(`TestPostgresSqlExecutor: unhandled SQL query: ${compact}`);
	}
}
