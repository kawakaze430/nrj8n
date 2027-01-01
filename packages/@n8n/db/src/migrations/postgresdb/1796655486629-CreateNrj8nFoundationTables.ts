import type { MigrationContext, ReversibleMigration } from '../migration-types';

/**
 * Register the shared NRJ8N tables with the host PostgreSQL migration runner.
 * This is the canonical replacement for the earlier standalone SQL sketch.
 */
export class CreateNrj8nFoundationTables1796655486629 implements ReversibleMigration {
	async up({ escape, runQuery }: MigrationContext) {
		const memberships = escape.tableName('nrj8n_tenant_memberships');
		const credentials = escape.tableName('nrj8n_api_key_hashes');
		const ledger = escape.tableName('nrj8n_usage_audit_ledger');
		const heads = escape.tableName('nrj8n_usage_audit_heads');
		await runQuery(`CREATE TABLE IF NOT EXISTS ${memberships} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			actor_id TEXT NOT NULL,
			roles JSONB NOT NULL DEFAULT '[]'::jsonb,
			permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
			active BOOLEAN NOT NULL DEFAULT TRUE,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id, actor_id)
		)`);
		await runQuery(`CREATE INDEX IF NOT EXISTS ${escape.indexName('nrj8n_mem_actor_idx')}
			ON ${memberships} (actor_id, tenant_id) WHERE active = TRUE`);

		await runQuery(`CREATE TABLE IF NOT EXISTS ${credentials} (
			id TEXT PRIMARY KEY,
			lookup_hash CHAR(64) NOT NULL UNIQUE,
			actor_id TEXT NOT NULL,
			tenant_id TEXT NOT NULL,
			scopes JSONB NOT NULL DEFAULT '[]'::jsonb,
			revoked_at TIMESTAMPTZ NULL,
			expires_at TIMESTAMPTZ NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`);
		await runQuery(`CREATE INDEX IF NOT EXISTS ${escape.indexName('nrj8n_key_actor_idx')}
			ON ${credentials} (tenant_id, actor_id)`);

		await runQuery(`CREATE TABLE IF NOT EXISTS ${ledger} (
			id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			actor_id TEXT NOT NULL,
			feature_id TEXT NOT NULL,
			entity_id TEXT NOT NULL,
			action TEXT NOT NULL,
			latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
			prev_checksum CHAR(64) NOT NULL,
			entry_checksum CHAR(64) NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`);
		// These also reject a fork in any manually installed legacy ledger.
		await runQuery(`CREATE UNIQUE INDEX IF NOT EXISTS ${escape.indexName('nrj8n_ledger_prev_uq')}
			ON ${ledger} (tenant_id, prev_checksum)`);
		await runQuery(`CREATE UNIQUE INDEX IF NOT EXISTS ${escape.indexName('nrj8n_ledger_entry_uq')}
			ON ${ledger} (tenant_id, entry_checksum)`);
		await runQuery(`CREATE INDEX IF NOT EXISTS ${escape.indexName('nrj8n_ledger_tenant_ts_idx')}
			ON ${ledger} (tenant_id, created_at DESC, id DESC)`);

		await runQuery(`CREATE TABLE IF NOT EXISTS ${heads} (
			tenant_id TEXT PRIMARY KEY,
			entry_checksum CHAR(64) NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`);

		// Validate the entire pre-existing chain before establishing heads. A
		// disconnected chain, cycle, missing genesis or fork is a hard blocker;
		// never rewrite a historic audit row as part of migration.
		const unreachable = await runQuery<Array<{ tenant_id: string }>>(`
			WITH RECURSIVE reachable AS (
				SELECT tenant_id, entry_checksum FROM ${ledger}
				WHERE prev_checksum = repeat('0', 64)
				UNION
				SELECT child.tenant_id, child.entry_checksum
				FROM ${ledger} AS child
				JOIN reachable AS parent ON child.tenant_id = parent.tenant_id
					AND child.prev_checksum = parent.entry_checksum
			)
			SELECT ledger.tenant_id FROM ${ledger} AS ledger
			LEFT JOIN reachable ON reachable.tenant_id = ledger.tenant_id
				AND reachable.entry_checksum = ledger.entry_checksum
			WHERE reachable.entry_checksum IS NULL LIMIT 1`);
		if (unreachable.length) {
			throw new Error(
				'Legacy NRJ8N ledger contains unreachable audit entries; restore verified history.',
			);
		}
		await runQuery(`INSERT INTO ${heads} (tenant_id, entry_checksum, updated_at)
			SELECT parent.tenant_id, parent.entry_checksum, parent.created_at
			FROM ${ledger} AS parent
			WHERE NOT EXISTS (
				SELECT 1 FROM ${ledger} AS child
				WHERE child.tenant_id = parent.tenant_id
					AND child.prev_checksum = parent.entry_checksum
			) ON CONFLICT (tenant_id) DO NOTHING`);
		const invalidHeads = await runQuery<Array<{ tenant_id: string }>>(`
			SELECT head.tenant_id FROM ${heads} AS head
			LEFT JOIN ${ledger} AS parent ON parent.tenant_id = head.tenant_id
				AND parent.entry_checksum = head.entry_checksum
			WHERE parent.entry_checksum IS NULL OR EXISTS (
				SELECT 1 FROM ${ledger} AS child
				WHERE child.tenant_id = head.tenant_id
					AND child.prev_checksum = head.entry_checksum
			) LIMIT 1`);
		if (invalidHeads.length) {
			throw new Error('Existing NRJ8N ledger head disagrees with the verified chain.');
		}

		const immutable = escape.functionName('nrj8n_ledger_immutable');
		const immutableTrigger = escape.triggerName('nrj8n_ledger_immutable_trigger');
		await runQuery(`CREATE OR REPLACE FUNCTION ${immutable}() RETURNS trigger AS $$
			BEGIN
				RAISE EXCEPTION 'NRJ8N usage audit ledger is append-only';
			END;
			$$ LANGUAGE plpgsql`);
		await runQuery(`DROP TRIGGER IF EXISTS ${immutableTrigger} ON ${ledger}`);
		await runQuery(`CREATE TRIGGER ${immutableTrigger}
			BEFORE UPDATE OR DELETE OR TRUNCATE ON ${ledger}
			FOR EACH STATEMENT EXECUTE FUNCTION ${immutable}()`);

		const parentGuard = escape.functionName('nrj8n_ledger_parent_guard');
		const parentTrigger = escape.triggerName('nrj8n_ledger_parent_trigger');
		await runQuery(`CREATE OR REPLACE FUNCTION ${parentGuard}() RETURNS trigger AS $$
			BEGIN
				IF NEW.prev_checksum <> repeat('0', 64) AND NOT EXISTS (
					SELECT 1 FROM ${ledger} WHERE tenant_id = NEW.tenant_id
						AND entry_checksum = NEW.prev_checksum
				) THEN
					RAISE EXCEPTION 'NRJ8N usage audit ledger parent is missing';
				END IF;
				RETURN NEW;
			END;
			$$ LANGUAGE plpgsql`);
		await runQuery(`DROP TRIGGER IF EXISTS ${parentTrigger} ON ${ledger}`);
		await runQuery(`CREATE TRIGGER ${parentTrigger}
			BEFORE INSERT ON ${ledger}
			FOR EACH ROW EXECUTE FUNCTION ${parentGuard}()`);
	}

	async down({ escape, runQuery }: MigrationContext) {
		// Rollback must not silently destroy identity, credentials or audit data.
		const tables = [
			'nrj8n_usage_audit_heads',
			'nrj8n_usage_audit_ledger',
			'nrj8n_api_key_hashes',
			'nrj8n_tenant_memberships',
		];
		for (const table of tables) {
			const rows = await runQuery<Array<{ has_data: boolean }>>(
				`SELECT EXISTS(SELECT 1 FROM ${escape.tableName(table)}) AS has_data`,
			);
			const hasData: unknown = rows[0]?.has_data;
			if (typeof hasData !== 'boolean' || hasData) {
				throw new Error(
					'NRJ8N foundation rollback blocked: preserve and migrate existing data first.',
				);
			}
		}
		for (const table of tables) {
			await runQuery(`DROP TABLE ${escape.tableName(table)}`);
		}
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_ledger_parent_guard')}()`);
		await runQuery(`DROP FUNCTION ${escape.functionName('nrj8n_ledger_immutable')}()`);
	}
}
